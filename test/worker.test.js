import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import worker from '../src/index.js';

const SECRET = 'test-webhook-secret';
const SIG_HEADER = 'X-Webhook-Signature';

function signature(body, t = Math.floor(Date.now() / 1000), secret = SECRET) {
  const v1 = createHmac('sha256', secret).update(`${t}.`).update(body).digest('hex');
  return `t=${t},v1=${v1}`;
}

function request(body, header = SIG_HEADER, t = Math.floor(Date.now() / 1000)) {
  return new Request('https://worker.example/', {
    method: 'POST',
    headers: { [header]: signature(body, t) },
    body,
  });
}

function makeEnv(sent, overrides = {}, failOn = null) {
  return {
    WEBHOOK_SECRET: SECRET,
    MAIL_FROM: 'webhook@example.com',
    MAIL_TO: 'a@example.com, b@example.com',
    SEND_EMAIL: {
      async send(message) {
        if (failOn && message.to === failOn) {
          throw new Error('destination address is not a verified address');
        }
        sent.push(message);
      },
    },
    ...overrides,
  };
}

function memoryKv() {
  const data = new Map();
  return {
    async get(key) {
      return data.has(key) ? data.get(key) : null;
    },
    async put(key, value) {
      data.set(key, value);
    },
  };
}

test('generic JSON payload renders readable details, not raw JSON', async () => {
  const sent = [];
  const body = JSON.stringify({
    type: 'order.created',
    message: 'A new order was paid',
    timestamp: '2026-12-20T00:00:00Z',
    source: 'shop',
    data: { order_id: 'A-123', amount: 42, currency: 'CNY' },
  });

  const res = await worker.fetch(request(body), makeEnv(sent));
  assert.equal(res.status, 200);
  assert.equal(sent.length, 2);
  assert.match(sent[0].subject, /\[webhook2mail\].*order\.created/);
  assert.match(sent[0].text, /order_id: A-123/);
  assert.match(sent[0].text, /amount: 42/);
  assert.doesNotMatch(sent[0].text, /\{"type"/);
  assert.doesNotMatch(sent[0].html, /\{"type"/);
});

test('Tailscale payload keeps Tailscale subject when header is configured', async () => {
  const sent = [];
  const body = JSON.stringify([
    {
      type: 'nodeCreated',
      tailnet: 'example.com',
      message: 'a node joined',
      timestamp: '2026-12-20T00:00:00Z',
      data: { actor: 'alice@example.com', nodeID: 'n123' },
    },
  ]);
  const env = makeEnv(sent, {
    WEBHOOK_SIGNATURE_HEADER: 'Tailscale-Webhook-Signature',
  });

  const res = await worker.fetch(
    request(body, 'Tailscale-Webhook-Signature'),
    env,
  );
  assert.equal(res.status, 200);
  assert.match(sent[0].subject, /^\[Tailscale\] nodeCreated/);
  assert.match(sent[0].html, /alice@example\.com/);
  assert.match(sent[0].html, /n123/);
});

test('HTML in payload is escaped', async () => {
  const sent = [];
  const body = JSON.stringify({
    type: 'demo',
    message: '<img src=x onerror=alert(1)>',
  });
  const res = await worker.fetch(request(body), makeEnv(sent));
  assert.equal(res.status, 200);
  assert.match(sent[0].html, /&lt;img/);
  assert.doesNotMatch(sent[0].html, /<img src=x/);
});

test('invalid signature is rejected', async () => {
  const sent = [];
  const res = await worker.fetch(
    new Request('https://worker.example/', {
      method: 'POST',
      headers: { [SIG_HEADER]: 't=1,v1=deadbeef' },
      body: '{}',
    }),
    makeEnv(sent),
  );
  assert.equal(res.status, 401);
  assert.equal(sent.length, 0);
});

test('missing WEBHOOK_SECRET fails closed and sends nothing', async () => {
  const sent = [];
  const env = makeEnv(sent);
  delete env.WEBHOOK_SECRET;
  const body = JSON.stringify({ type: 'policyUpdate', message: 'x' });
  const res = await worker.fetch(request(body), env);
  assert.equal(res.status, 401);
  assert.equal(sent.length, 0);
});

test('stale timestamp is rejected', async () => {
  const sent = [];
  const body = JSON.stringify({ type: 'demo' });
  const t = Math.floor(Date.now() / 1000) - 100_000;
  const res = await worker.fetch(request(body, SIG_HEADER, t), makeEnv(sent));
  assert.equal(res.status, 401);
  assert.equal(sent.length, 0);
});

test('future timestamp is rejected', async () => {
  const sent = [];
  const body = JSON.stringify({ type: 'demo' });
  const t = Math.floor(Date.now() / 1000) + 3_600;
  const res = await worker.fetch(request(body, SIG_HEADER, t), makeEnv(sent));
  assert.equal(res.status, 401);
  assert.equal(sent.length, 0);
});

test('invalid tolerance fails closed', async () => {
  for (const value of ['abc', '-5', '604800000']) {
    const sent = [];
    const env = makeEnv(sent, { WEBHOOK_TOLERANCE_SECONDS: value });
    const res = await worker.fetch(request('{"type":"demo"}'), env);
    assert.equal(res.status, 500, `tolerance=${value}`);
    assert.equal(sent.length, 0);
  }
});

test('replaying the same signed request does not send twice when KV is bound', async () => {
  const sent = [];
  const body = JSON.stringify({ type: 'demo' });
  const env = makeEnv(sent, { REPLAY_KV: memoryKv() });

  const r1 = await worker.fetch(request(body), env);
  const r2 = await worker.fetch(request(body), env);

  assert.equal(r1.status, 200);
  assert.equal(r2.status, 200);
  assert.equal(sent.length, 2); // one email per each of the 2 recipients
  assert.match(await r2.text(), /duplicate/);
});

test('deeply nested arrays do not crash rendering', async () => {
  const sent = [];
  const body = `{"type":"t","a":${'['.repeat(6000)}${']'.repeat(6000)}}`;
  const res = await worker.fetch(request(body), makeEnv(sent));
  assert.equal(res.status, 200);
  assert.equal(sent.length, 2);
});

test('oversized body is rejected', async () => {
  const sent = [];
  const body = 'x'.repeat(70 * 1024);
  const res = await worker.fetch(request(body), makeEnv(sent));
  assert.equal(res.status, 413);
  assert.equal(sent.length, 0);
});

test('oversized streaming body without content-length is rejected', async () => {
  const sent = [];
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(70 * 1024));
      controller.close();
    },
  });
  const req = new Request('https://worker.example/', {
    method: 'POST',
    body,
    duplex: 'half',
  });
  const res = await worker.fetch(req, makeEnv(sent));
  assert.equal(res.status, 413);
  assert.equal(sent.length, 0);
});

test('too many events are rejected', async () => {
  const sent = [];
  const body = JSON.stringify(
    Array.from({ length: 51 }, (_, i) => ({ type: 'e', n: i })),
  );
  const res = await worker.fetch(request(body), makeEnv(sent));
  assert.equal(res.status, 400);
  assert.equal(sent.length, 0);
});

test('one failing recipient returns 200 partial without leaking addresses', async () => {
  const sent = [];
  const body = JSON.stringify({ type: 'demo' });
  const res = await worker.fetch(
    request(body),
    makeEnv(sent, {}, 'a@example.com'),
  );
  assert.equal(res.status, 200);
  assert.equal(sent.length, 1);
  const text = await res.text();
  assert.match(text, /^partial/);
  assert.doesNotMatch(text, /@/);
});

test('total failure returns 500 without leaking addresses', async () => {
  const sent = [];
  const body = JSON.stringify({ type: 'demo' });
  const env = makeEnv(sent, {}, 'a@example.com');
  env.SEND_EMAIL.send = async () => {
    throw new Error('destination address is not a verified address');
  };
  const res = await worker.fetch(request(body), env);
  assert.equal(res.status, 500);
  assert.doesNotMatch(await res.text(), /@/);
});

test('missing MAIL_TO fails closed', async () => {
  const sent = [];
  const env = makeEnv(sent);
  delete env.MAIL_TO;
  const res = await worker.fetch(request('{"type":"demo"}'), env);
  assert.equal(res.status, 500);
  assert.equal(sent.length, 0);
});

test('recipient cap is enforced', async () => {
  const sent = [];
  const env = makeEnv(sent, {
    MAIL_TO: Array.from({ length: 30 }, (_, i) => `u${i}@example.com`).join(','),
  });
  const res = await worker.fetch(request('{"type":"demo"}'), env);
  assert.equal(res.status, 200);
  assert.equal(sent.length, 20);
});

test('control characters do not reach subject or text details', async () => {
  const sent = [];
  const body = JSON.stringify({
    type: 'a\u0000b\u001bd',
    message: 'x',
    note: 'a\r\n.\r\nQUIT',
  });
  const res = await worker.fetch(request(body), makeEnv(sent));
  assert.equal(res.status, 200);
  assert.doesNotMatch(sent[0].subject, /[\u0000-\u001F\u007F]/);
  assert.doesNotMatch(sent[0].text, /\r/);
});

test('duplicate timestamp fields fail closed', async () => {
  const sent = [];
  const body = JSON.stringify({ type: 'demo' });
  const t = Math.floor(Date.now() / 1000);
  const good = signature(body, t);
  const header = `${good},t=${t + 1}`;
  const req = new Request('https://worker.example/', {
    method: 'POST',
    headers: { [SIG_HEADER]: header },
    body,
  });
  const res = await worker.fetch(req, makeEnv(sent));
  assert.equal(res.status, 401);
  assert.equal(sent.length, 0);
});

test('multiple v1 values allow rotation', async () => {
  const sent = [];
  const body = JSON.stringify({ type: 'demo' });
  const t = Math.floor(Date.now() / 1000);
  const good = signature(body, t);
  const header = `t=${t},v1=${'0'.repeat(64)},v1=${good.split('v1=')[1]}`;
  const req = new Request('https://worker.example/', {
    method: 'POST',
    headers: { [SIG_HEADER]: header },
    body,
  });
  const res = await worker.fetch(req, makeEnv(sent));
  assert.equal(res.status, 200);
  assert.equal(sent.length, 2);
});

test('signature header name must match configuration', async () => {
  const sent = [];
  const body = JSON.stringify({ type: 'demo' });
  const res = await worker.fetch(
    request(body, 'Tailscale-Webhook-Signature'),
    makeEnv(sent),
  );
  assert.equal(res.status, 401);
  assert.equal(sent.length, 0);
});

test('rate limiter rejects before reading or sending', async () => {
  const sent = [];
  const env = makeEnv(sent, {
    RATE_LIMITER: {
      async limit() {
        return { success: false };
      },
    },
  });
  const res = await worker.fetch(request('{"type":"demo"}'), env);
  assert.equal(res.status, 429);
  assert.equal(sent.length, 0);
});

test('tailscale test events are ignored without sending', async () => {
  const sent = [];
  const body = JSON.stringify([
    { type: 'test', tailnet: 'example.com', message: 'test event' },
  ]);
  const res = await worker.fetch(request(body), makeEnv(sent));
  assert.equal(res.status, 200);
  assert.equal(sent.length, 0);
  assert.match(await res.text(), /ignored test event/);
});

test('policyUpdate renders a readable diff instead of full policies', async () => {
  const sent = [];
  const oldPolicy = 'tagOwners: {}\ngrants:\n  - src: member\n    dst: self\n';
  const newPolicy = 'tagOwners: {}\ngrants:\n  - src: group:me\n    dst: self\n';
  const body = JSON.stringify([
    {
      type: 'policyUpdate',
      tailnet: 'example.com',
      message: 'Tailnet policy file updated',
      timestamp: '2026-12-20T00:00:00Z',
      data: {
        url: 'https://login.tailscale.com/admin/acls',
        oldPolicy,
        newPolicy,
        actor: 'alice@example.com',
      },
    },
  ]);

  const res = await worker.fetch(request(body), makeEnv(sent));
  assert.equal(res.status, 200);
  assert.match(sent[0].subject, /Tailnet policy updated/);
  assert.match(sent[0].text, /Policy changes:/);
  assert.match(sent[0].text, /- .*src: member/);
  assert.match(sent[0].text, /\+ .*src: group:me/);
  assert.doesNotMatch(sent[0].text, /oldPolicy:/);
  assert.match(sent[0].html, /Policy changes/);
});

test('non-POST methods are rejected', async () => {
  const res = await worker.fetch(
    new Request('https://worker.example/', { method: 'GET' }),
    makeEnv([]),
  );
  assert.equal(res.status, 405);
});

test('raw bytes are signed, including invalid UTF-8', async () => {
  const sent = [];
  const body = Buffer.concat([
    Buffer.from('{"type":"t","x":"'),
    Buffer.from([0xff, 0xfe]),
    Buffer.from('"}'),
  ]);
  const t = Math.floor(Date.now() / 1000);
  const v1 = createHmac('sha256', SECRET)
    .update(`${t}.`)
    .update(body)
    .digest('hex');
  const req = new Request('https://worker.example/', {
    method: 'POST',
    headers: { [SIG_HEADER]: `t=${t},v1=${v1}` },
    body,
  });
  const res = await worker.fetch(req, makeEnv(sent));
  assert.equal(res.status, 200);
  assert.equal(sent.length, 2);
});
