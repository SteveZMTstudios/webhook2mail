// webhook2mail: generic signed webhook -> human-readable email.
//
// Signature contract (default header `X-Webhook-Signature`):
//   t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>
//
// Tailscale works with the same contract: set
// WEBHOOK_SIGNATURE_HEADER=Tailscale-Webhook-Signature.
//
// Secrets and recipient addresses are Wrangler secrets. Nothing sensitive is
// rendered, logged, or stored in this file.

const MAX_BODY_BYTES = 64 * 1024;
const MAX_EVENTS = 50;
const MAX_RECIPIENTS = 20;
const MAX_VALUE_CHARS = 900;
const MAX_TEXT_CHARS = 100_000;
const MAX_HTML_CHARS = 200_000;
const MAX_DETAIL_ENTRIES = 100;
const DEFAULT_TOLERANCE_SECONDS = 90_000; // Tailscale retries for up to 24h.
const MAX_TOLERANCE_SECONDS = 93_600;
const enc = new TextEncoder();

export default {
  async fetch(request, env) {
    if (request.method !== 'POST') {
      return text('method not allowed', 405);
    }

    if (env.RATE_LIMITER) {
      const key = request.headers.get('cf-connecting-ip') || 'unknown';
      const { success } = await env.RATE_LIMITER.limit({ key });
      if (!success) return text('rate limited', 429);
    }

    const declared = Number(request.headers.get('content-length') || 0);
    if (declared > MAX_BODY_BYTES) {
      return text('payload too large', 413);
    }

    const bytes = await readBody(request);
    if (!bytes) {
      return text('payload too large', 413);
    }

    const signatureHeader = env.WEBHOOK_SIGNATURE_HEADER || 'X-Webhook-Signature';
    const tolerance = parseTolerance(env.WEBHOOK_TOLERANCE_SECONDS);
    if (tolerance === null) {
      return text('invalid WEBHOOK_TOLERANCE_SECONDS', 500);
    }
    const digest = await verifySignature(
      bytes,
      request.headers.get(signatureHeader),
      env.WEBHOOK_SECRET,
      tolerance,
    );
    if (!digest) {
      return text('invalid signature', 401);
    }

    if (env.REPLAY_KV) {
      const key = `replay:${digest}`;
      const seen = await env.REPLAY_KV.get(key);
      if (seen) return text('duplicate', 200);
      await env.REPLAY_KV.put(key, '1', {
        expirationTtl: Math.min(Math.max(tolerance, 60), 7 * 24 * 60 * 60),
      });
    }

    const raw = new TextDecoder().decode(bytes);
    let payload;
    try {
      payload = JSON.parse(raw);
    } catch {
      return text('invalid json', 400);
    }

    const maxEvents = positiveInt(env.MAX_EVENTS, MAX_EVENTS, 200);
    const events = normalizeEvents(payload, maxEvents);
    if (events.error) {
      return text(events.error, 400);
    }

    // Tailscale's test endpoint sends type "test". Ignore it so a test event
    // cannot send mail; real events still render normally.
    const visibleEvents = events.value.filter(
      (event) => !(event && typeof event === 'object' && event.type === 'test'),
    );
    if (visibleEvents.length === 0) {
      return text('ignored test event', 200);
    }

    const from = String(env.MAIL_FROM || '').trim();
    if (!isEmail(from)) {
      return text('MAIL_FROM is missing or invalid', 500);
    }

    const recipients = parseRecipients(env.MAIL_TO);
    if (recipients.length === 0) {
      return text('MAIL_TO is missing or invalid', 500);
    }

    let subject;
    let textBody;
    let htmlBody;
    try {
      subject = makeSubject(visibleEvents);
      textBody = makeText(visibleEvents);
      htmlBody = makeHtml(visibleEvents);
    } catch {
      return text('render failed', 400);
    }

    const failures = [];
    let sent = 0;

    for (const to of recipients) {
      try {
        await env.SEND_EMAIL.send({
          from,
          to,
          subject,
          text: textBody,
          html: htmlBody,
        });
        sent++;
      } catch (err) {
        const msg = err && err.message ? err.message : String(err);
        failures.push(`${to}: ${msg}`);
      }
    }

    if (failures.length) {
      console.warn(
        'webhook2mail partial failure:',
        `${failures.length} recipient(s) failed`,
      );
    }

    // Tailscale retries failed deliveries for up to 24 hours. A single bad
    // recipient must not make the whole event retry and duplicate mail.
    if (sent === 0) {
      return text(`send failed (0/${recipients.length} delivered)`, 500);
    }
    if (failures.length) {
      return text(`partial (${failures.length}/${recipients.length} failed)`, 200);
    }
    return text('ok', 200);
  },
};

async function readBody(request) {
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_BODY_BYTES) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function positiveInt(value, fallback, max) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(Math.floor(n), max);
}

function parseTolerance(value) {
  if (value === undefined || value === null || value === '') {
    return DEFAULT_TOLERANCE_SECONDS;
  }
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0 || n > MAX_TOLERANCE_SECONDS) {
    return null;
  }
  return Math.floor(n);
}

async function verifySignature(bodyBytes, header, secret, toleranceSeconds) {
  if (!header || !secret) return null;

  const parts = {};
  for (const item of header.split(',')) {
    const i = item.indexOf('=');
    if (i <= 0) continue;
    const key = item.slice(0, i).trim();
    const value = item.slice(i + 1).trim();
    if (key === 'v1') {
      (parts.v1 ||= []).push(value.toLowerCase());
    } else if (key === 't') {
      if (parts.t !== undefined) return null;
      parts.t = value;
    }
  }

  const t = parts.t;
  if (!t || !/^\d+$/.test(t)) return null;
  if (!parts.v1 || parts.v1.length === 0) return null;

  // Past window is generous for Tailscale retries; future timestamps are
  // limited to a small clock-skew allowance.
  const age = Date.now() / 1000 - Number(t);
  if (!Number.isFinite(age) || age > toleranceSeconds || age < -300) {
    return null;
  }

  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
  const prefix = enc.encode(`${t}.`);
  const message = new Uint8Array(prefix.length + bodyBytes.length);
  message.set(prefix, 0);
  message.set(bodyBytes, prefix.length);

  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
  const expected = [...mac].map((b) => b.toString(16).padStart(2, '0')).join('');

  for (const candidate of parts.v1) {
    const sigBytes = hexToBytes(candidate);
    if (!sigBytes) continue;
    let ok = false;
    try {
      ok = await crypto.subtle.verify('HMAC', key, sigBytes, message);
    } catch {
      ok = false;
    }
    if (ok) return expected;
  }
  return null;
}

function hexToBytes(hex) {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function normalizeEvents(payload, maxEvents) {
  let list;
  if (Array.isArray(payload)) {
    list = payload;
  } else if (payload && Array.isArray(payload.events)) {
    list = payload.events;
  } else if (payload && typeof payload === 'object') {
    list = [payload];
  } else {
    return { error: 'unsupported payload' };
  }

  if (list.length === 0) return { error: 'no events' };
  if (list.length > maxEvents) return { error: 'too many events' };
  return { value: list };
}

function parseRecipients(value) {
  const seen = new Set();
  const out = [];
  for (const item of String(value || '').split(/[\s,;]+/)) {
    const addr = item.trim();
    if (!addr || !isEmail(addr) || seen.has(addr.toLowerCase())) continue;
    seen.add(addr.toLowerCase());
    out.push(addr);
    if (out.length >= MAX_RECIPIENTS) break;
  }
  return out;
}

function isEmail(value) {
  return /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(String(value || ''));
}

function isTailscale(event) {
  return Boolean(event && typeof event === 'object' && event.tailnet && event.type);
}

function titleOf(event, index) {
  if (isPolicyUpdate(event)) return 'Tailnet policy updated';
  return clean(
    String(
      event?.type ||
        event?.event ||
        event?.name ||
        event?.subject ||
        `Event ${index + 1}`,
    ),
  );
}

function isPolicyUpdate(event) {
  return Boolean(
    event &&
      typeof event === 'object' &&
      event.type === 'policyUpdate' &&
      event.data &&
      typeof event.data.oldPolicy === 'string' &&
      typeof event.data.newPolicy === 'string',
  );
}

function timeOf(event) {
  return clean(String(event?.timestamp || event?.time || event?.created_at || ''));
}

function sourceOf(event) {
  return clean(String(event?.tailnet || event?.source || event?.service || ''));
}

function messageOf(event) {
  return clean(String(event?.message || event?.description || event?.summary || ''));
}

function makeSubject(events) {
  const titles = [...new Set(events.map((e, i) => titleOf(e, i)))];
  const prefix = events.every(isTailscale) ? '[Tailscale]' : '[webhook2mail]';
  const subject =
    events.length === 1
      ? `${prefix} ${titles[0]}`
      : `${prefix} ${events.length} events: ${titles.join(', ')}`;
  return clean(subject).slice(0, 200);
}

function makeText(events) {
  const lines = [
    'Webhook notification',
    `${events.length} event${events.length === 1 ? '' : 's'} · ${new Date().toISOString()}`,
    '',
  ];

  events.forEach((event, index) => {
    lines.push(`[${titleOf(event, index)}]`);
    const time = timeOf(event);
    const source = sourceOf(event);
    const message = messageOf(event);
    if (time) lines.push(`Time: ${time}`);
    if (source) lines.push(`Source: ${source}`);
    if (message) lines.push(`Message: ${message}`);
    const details = detailEntries(event);
    if (details.length) {
      lines.push('Details:');
      for (const [key, value] of details) {
        lines.push(`  ${clean(key)}: ${valueToText(value)}`);
      }
    }
    if (isPolicyUpdate(event)) {
      lines.push('Policy changes:');
      for (const { kind, text } of policyDiffLines(event)) {
        const prefix = kind === 'add' ? '+' : kind === 'del' ? '-' : ' ';
        lines.push(`${prefix} ${text}`);
      }
    }
    if (index !== events.length - 1) lines.push('', '---', '');
  });

  return lines.join('\n').slice(0, MAX_TEXT_CHARS);
}

function makeHtml(events) {
  const cards = [];
  let total = 0;
  for (let i = 0; i < events.length; i++) {
    const card = renderCard(events[i], i);
    if (total + card.length > MAX_HTML_CHARS) {
      cards.push(
        `<p style="color:#666;font-size:13px">More events were truncated.</p>`,
      );
      break;
    }
    cards.push(card);
    total += card.length;
  }

  return `<!doctype html>
<html><body style="margin:0;padding:0;background:#f4f4f5">
<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;max-width:640px;margin:0 auto;padding:24px;color:#18181b">
  <div style="font-size:20px;font-weight:650;margin:0 0 4px">Webhook notification</div>
  <div style="color:#71717a;font-size:13px;margin:0 0 20px">${events.length} event${events.length === 1 ? '' : 's'} · ${esc(new Date().toISOString())}</div>
  ${cards.join('')}
  <div style="color:#a1a1aa;font-size:12px;margin-top:20px">Sent by webhook2mail</div>
</div>
</body></html>`;
}

function renderCard(event, index) {
  const title = titleOf(event, index);
  const time = timeOf(event);
  const source = sourceOf(event);
  const message = messageOf(event);
  const details = detailEntries(event);
  const meta = [time, source].filter(Boolean).join(' · ');

  const rows = details
    .map(
      ([key, value]) => `<tr>
        <td style="padding:5px 12px 5px 0;color:#71717a;font-size:12px;vertical-align:top;white-space:nowrap">${esc(clean(key))}</td>
        <td style="padding:5px 0;font-size:13px;vertical-align:top;overflow-wrap:anywhere;word-break:break-word">${valueToHtml(value)}</td>
      </tr>`,
    )
    .join('');

  return `<div style="border-left:4px solid ${isTailscale(event) ? '#2563eb' : '#059669'};background:#fff;border-radius:8px;padding:16px 18px;margin:0 0 14px;box-shadow:0 1px 2px rgba(0,0,0,.06)">
    <div style="font-size:16px;font-weight:600;line-height:1.3">${esc(title)}</div>
    ${meta ? `<div style="color:#71717a;font-size:12px;margin-top:3px">${esc(meta)}</div>` : ''}
    ${message ? `<div style="font-size:14px;line-height:1.55;margin-top:10px;white-space:pre-wrap">${esc(message)}</div>` : ''}
    ${rows ? `<table style="width:100%;border-collapse:collapse;margin-top:10px">${rows}</table>` : ''}
    ${isPolicyUpdate(event) ? policyDiffHtml(event) : ''}
  </div>`;
}

function detailEntries(event) {
  if (!event || typeof event !== 'object') {
    return [['value', String(event)]];
  }

  const skip = new Set([
    'type',
    'event',
    'name',
    'subject',
    'message',
    'description',
    'summary',
    'timestamp',
    'time',
    'created_at',
    'tailnet',
    'source',
    'service',
    'version',
  ]);
  if (isPolicyUpdate(event)) {
    skip.add('oldPolicy');
    skip.add('newPolicy');
  }
  const entries = [];
  const seen = new Set();

  for (const [key, value] of Object.entries(event)) {
    if (skip.has(key)) continue;
    if (key === 'data' && value && typeof value === 'object' && !Array.isArray(value)) {
      for (const [dataKey, dataValue] of Object.entries(value)) {
        if (skip.has(dataKey)) continue;
        if (seen.has(dataKey)) continue;
        seen.add(dataKey);
        entries.push([dataKey, dataValue]);
      }
      continue;
    }
    if (seen.has(key)) continue;
    seen.add(key);
    entries.push([key, value]);
  }

  return entries.slice(0, MAX_DETAIL_ENTRIES);
}

function policyDiffLines(event) {
  const oldLines = splitPolicyLines(event.data.oldPolicy);
  const newLines = splitPolicyLines(event.data.newPolicy);
  return condenseDiff(diffLines(oldLines, newLines), 3, 120);
}

function splitPolicyLines(text) {
  const lines = String(text).replace(/\r\n?/g, '\n').split('\n');
  if (lines.length && lines[lines.length - 1] === '') lines.pop();
  return lines.map((line) =>
    line.length > 500 ? `${line.slice(0, 500)}…` : line,
  );
}

function diffLines(a, b) {
  if (a.length * b.length > 250_000) {
    return prefixSuffixDiff(a, b);
  }

  const n = a.length;
  const m = b.length;
  const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));

  for (let i = n - 1; i >= 0; i--) {
    const row = dp[i];
    const next = dp[i + 1];
    for (let j = m - 1; j >= 0; j--) {
      row[j] = a[i] === b[j] ? next[j + 1] + 1 : Math.max(next[j], row[j + 1]);
    }
  }

  const ops = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      ops.push({ kind: 'context', text: a[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ kind: 'del', text: a[i] });
      i++;
    } else {
      ops.push({ kind: 'add', text: b[j] });
      j++;
    }
  }
  while (i < n) ops.push({ kind: 'del', text: a[i++] });
  while (j < m) ops.push({ kind: 'add', text: b[j++] });
  return ops;
}

function prefixSuffixDiff(a, b) {
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;

  let aEnd = a.length - 1;
  let bEnd = b.length - 1;
  while (aEnd >= start && bEnd >= start && a[aEnd] === b[bEnd]) {
    aEnd--;
    bEnd--;
  }

  const ops = [];
  for (let i = 0; i < start; i++) ops.push({ kind: 'context', text: a[i] });
  for (let i = start; i <= aEnd; i++) ops.push({ kind: 'del', text: a[i] });
  for (let i = start; i <= bEnd; i++) ops.push({ kind: 'add', text: b[i] });
  for (let i = aEnd + 1; i < a.length; i++) {
    ops.push({ kind: 'context', text: a[i] });
  }
  return ops;
}

function condenseDiff(ops, context, maxLines) {
  const keep = new Array(ops.length).fill(false);
  ops.forEach((op, i) => {
    if (op.kind === 'context') return;
    const from = Math.max(0, i - context);
    const to = Math.min(ops.length - 1, i + context);
    for (let k = from; k <= to; k++) keep[k] = true;
  });

  if (!keep.some(Boolean)) {
    return [{ kind: 'context', text: 'No policy content changes.' }];
  }

  const out = [];
  let skipped = false;
  for (let i = 0; i < ops.length; i++) {
    if (!keep[i]) {
      skipped = true;
      continue;
    }
    if (skipped) {
      out.push({ kind: 'context', text: '…' });
      skipped = false;
    }
    out.push(ops[i]);
    if (out.length >= maxLines) {
      out.push({ kind: 'context', text: '… (truncated)' });
      break;
    }
  }
  return out;
}

function policyDiffHtml(event) {
  const lines = policyDiffLines(event);
  const rows = lines
    .map(({ kind, text }) => {
      const prefix = kind === 'add' ? '+' : kind === 'del' ? '-' : ' ';
      const color =
        kind === 'add' ? '#15803d' : kind === 'del' ? '#b91c1c' : '#52525b';
      const background =
        kind === 'add' ? '#f0fdf4' : kind === 'del' ? '#fef2f2' : 'transparent';
      return `<div style="color:${color};background:${background};white-space:pre-wrap;overflow-wrap:anywhere">${esc(prefix + ' ' + text)}</div>`;
    })
    .join('');

  return `<div style="margin-top:12px">
    <div style="color:#71717a;font-size:12px;margin-bottom:6px">Policy changes</div>
    <div style="border:1px solid #e4e4e7;border-radius:6px;padding:10px;background:#fafafa;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;line-height:1.5">${rows}</div>
  </div>`;
}

function valueToText(value, depth = 0) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return truncate(value);
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) {
    if (depth >= 4) return '[nested array]';
    const items = value.slice(0, MAX_DETAIL_ENTRIES);
    if (items.every((v) => v === null || typeof v !== 'object')) {
      return items.map((v) => valueToText(v, depth)).join(', ');
    }
    return items
      .map((v, i) => `#${i + 1} ${valueToText(v, depth + 1)}`)
      .join('; ');
  }
  if (typeof value === 'object') {
    if (depth >= 3) return '[nested object]';
    return Object.entries(value)
      .slice(0, MAX_DETAIL_ENTRIES)
      .map(([k, v]) => `${clean(k)}: ${valueToText(v, depth + 1)}`)
      .join('; ');
  }
  return truncate(String(value));
}

function valueToHtml(value, depth = 0) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return esc(truncate(value));
  if (typeof value === 'number' || typeof value === 'boolean') {
    return esc(String(value));
  }
  if (Array.isArray(value)) {
    if (depth >= 4) {
      return '<span style="color:#71717a">[nested array]</span>';
    }
    const items = value.slice(0, MAX_DETAIL_ENTRIES);
    if (items.every((v) => v === null || typeof v !== 'object')) {
      return items.map((v) => esc(valueToText(v))).join(', ');
    }
    return `<ul style="margin:0;padding-left:18px">${items
      .map((v) => `<li>${valueToHtml(v, depth + 1)}</li>`)
      .join('')}</ul>`;
  }
  if (typeof value === 'object') {
    if (depth >= 4) {
      return '<span style="color:#71717a">[nested object]</span>';
    }
    const rows = Object.entries(value)
      .slice(0, MAX_DETAIL_ENTRIES)
      .map(
        ([k, v]) => `<div><span style="color:#71717a">${esc(clean(k))}:</span> ${valueToHtml(v, depth + 1)}</div>`,
      )
      .join('');
    return `<div style="font-size:13px">${rows}</div>`;
  }
  return esc(truncate(String(value)));
}

function truncate(value) {
  const s = String(value).replace(/[\u0000-\u001F\u007F\u2028\u2029]+/g, ' ');
  return s.length > MAX_VALUE_CHARS ? `${s.slice(0, MAX_VALUE_CHARS)}…` : s;
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[c]);
}

function clean(value) {
  return String(value ?? '')
    .replace(/[\u0000-\u001F\u007F\u2028\u2029]+/g, ' ')
    .trim();
}

function text(body, status) {
  return new Response(body, {
    status,
    headers: { 'content-type': 'text/plain; charset=utf-8' },
  });
}
