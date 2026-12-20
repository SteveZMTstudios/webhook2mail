# webhook2mail

Convert signed webhook requests into readable email.

## Overview

webhook2mail is a Cloudflare Worker that verifies a signed webhook request and sends one readable email for each configured recipient. It does not print a JSON blob in the message body.

The Worker accepts any sender that uses the signature format described in [Signature contract](#signature-contract). The Tailscale webhook format works without code changes. Set `WEBHOOK_SIGNATURE_HEADER` to `Tailscale-Webhook-Signature`.

## How it works

```text
Webhook sender
      │  POST + signature header
      ▼
Cloudflare Worker
      │  verify HMAC-SHA256 over "<t>.<raw body>"
      │  deduplicate replay (KV, optional)
      │  rate limit per IP (binding, optional)
      ▼
Cloudflare Email Sending
      │
      └─► one readable email per recipient
```

## Features

- Verifies HMAC-SHA256 over the raw request body.
- Accepts an object, an array, or an object with an `events` array.
- Renders HTML cards and a plain-text fallback. The email body contains key-value details, not raw JSON.
- Renders Tailscale `policyUpdate` events as a line diff instead of dumping full policy files.
- Escapes all payload values and removes control characters from subjects and text.
- Limits request size, event count, recipient count, and rendered output.
- Returns `200` when at least one recipient receives the message. A total failure returns `5xx` so the sender can retry.
- Keeps secrets and recipient addresses in Wrangler secrets.

## Signature contract

The default header is `X-Webhook-Signature`:

```text
X-Webhook-Signature: t=1766188888,v1=0123456789abcdef...
```

`v1` is the lowercase hexadecimal HMAC-SHA256 of the following value, using `WEBHOOK_SECRET` as the key:

```text
<t>.<raw request body>
```

The timestamp is Unix time in seconds. Requests older than `WEBHOOK_TOLERANCE_SECONDS` (default `90000`, 25 hours) or more than 5 minutes in the future are rejected. The maximum tolerance is `93600` seconds. The Worker accepts multiple `v1` values so you can rotate secrets.

To use Tailscale, set `WEBHOOK_SIGNATURE_HEADER` to `Tailscale-Webhook-Signature`.

## Payload format

The Worker accepts these shapes:

```json
{ "type": "order.created", "message": "A new order", "data": { "id": 42 } }
```

```json
[{ "type": "a" }, { "type": "b" }]
```

```json
{ "events": [{ "type": "a" }, { "type": "b" }] }
```

Limits:

| Resource | Limit |
|---|---|
| Request body | 64 KiB |
| Events per request | 50 (`MAX_EVENTS`) |
| Recipients | 20 |
| Detail fields per event | 100 |
| Characters per value | 900 |

## Email rendering

The Worker uses the following fields when it renders an event:

| Field | Source |
|---|---|
| Title | `type`, `event`, `name`, or `subject` |
| Message | `message`, `description`, or `summary` |
| Metadata | `timestamp`, `time`, or `created_at`; `tailnet`, `source`, or `service` |
| Details | `data` and any other fields |

Objects and arrays render as readable key-value text. The Worker truncates long values and escapes HTML. Tailscale payloads use a `[Tailscale]` subject prefix; other payloads use `[webhook2mail]`.

For `policyUpdate`, the Worker hides `oldPolicy` and `newPolicy` and renders a unified line diff of the changed policy. Tailscale test events (`type: test`) are ignored and do not send email.

## Before you begin

You need the following resources:

- A Cloudflare account and a domain that uses Cloudflare DNS.
- Email Sending enabled for the sending domain.
- At least one verified destination address. The Workers Free plan accepts only verified destination addresses.
- A webhook sender that can compute the signature.
- Node.js 20 or later for tests, and Wrangler 4 for deployment.

## Set up

### 1. Install dependencies

```sh
npm install
npx wrangler login
```

### 2. Enable Email Sending

In the Cloudflare dashboard, go to **Compute** > **Email Service** > **Email Sending**, onboard your domain, and publish the DNS records that Cloudflare provides. Use a dedicated sending subdomain such as `notify.example.com` and a `noreply@` address so the Worker's sender identity is separate from human mailboxes.

You can also use the CLI:

```sh
npx wrangler email sending enable example.com
npx wrangler email sending enable notify.example.com
npx wrangler email sending dns get notify.example.com
```

### 3. Configure secrets

```sh
npx wrangler secret put WEBHOOK_SECRET
npx wrangler secret put MAIL_FROM
npx wrangler secret put MAIL_TO
```

Set `WEBHOOK_SIGNATURE_HEADER` only when the sender uses a different header:

```sh
npx wrangler secret put WEBHOOK_SIGNATURE_HEADER
# Tailscale-Webhook-Signature
```

| Secret | Example | Description |
|---|---|---|
| `WEBHOOK_SECRET` | Random value with 32 bytes or more | HMAC key. |
| `MAIL_FROM` | `noreply@notify.example.com` | Sender address on a dedicated Email Sending subdomain. |
| `MAIL_TO` | `you@example.com, you@example.net` | Recipients. Separate addresses with commas, semicolons, or whitespace. |
| `WEBHOOK_SIGNATURE_HEADER` | `X-Webhook-Signature` | Optional. Defaults to `X-Webhook-Signature`. |
| `WEBHOOK_TOLERANCE_SECONDS` | `90000` | Optional. Maximum accepted age of a request. |

### 4. Configure optional bindings

The repository's `wrangler.toml` contains commented examples for replay protection, rate limiting, and a custom domain. To use them, uncomment the blocks and set the values for your account.

For deployment-specific values, create an untracked `wrangler.production.toml` and deploy with that file:

```sh
npx wrangler deploy --config wrangler.production.toml
```

For a custom domain, add a route:

```toml
[[routes]]
pattern = "webhook2mail.example.com"
custom_domain = true
```

A custom domain can take several minutes to receive its certificate.

### 5. Deploy

```sh
npx wrangler deploy
```

Wrangler prints the Worker URL.

### 6. Register the webhook

Point the sender at the Worker URL and configure the same `WEBHOOK_SECRET`. No additional Worker configuration is required.

## Tailscale example

Use the Tailscale header and the secret that Tailscale returns when you create the endpoint:

```sh
npx wrangler secret put WEBHOOK_SIGNATURE_HEADER
# Tailscale-Webhook-Signature
npx wrangler secret put WEBHOOK_SECRET
```

Create the endpoint in **Settings** > **Webhooks**, or use the API:

```sh
curl -X POST "https://api.tailscale.com/api/v2/tailnet/-/webhooks" \
  -H "Authorization: Bearer $TS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "endpointUrl": "https://webhook2mail.example.com",
    "subscriptions": ["nodeCreated", "nodeNeedsApproval", "policyUpdate"]
  }'
```

The response contains the signing secret. It is shown only once.

## Security

The Worker URL is public. The HMAC signature is the access control. The Worker ignores Tailscale test events (`type: test`), so only real signed events can send email.

- The Worker checks the signature before it parses the request body.
- The Worker signs and verifies the raw bytes, not a re-serialized object.
- Signature comparison uses the platform's constant-time HMAC verification.
- The Worker returns counts only when delivery fails. It does not return recipient addresses.
- The Worker removes control characters from subjects and text.
- Replay protection uses `REPLAY_KV` and a TTL equal to the tolerance. KV does not provide strong consistency. For strict single-use semantics, use a Durable Object or a strongly consistent store.
- `RATE_LIMITER` applies a per-IP limit in each Cloudflare location. The included configuration allows 120 requests in 60 seconds.
- WAF rate-limiting rules apply to a zone, not to a `workers.dev` hostname. To use WAF rules, deploy on a custom domain and set `workers_dev` to `false`.
- Rotate `WEBHOOK_SECRET` if it leaks. Update the sender at the same time.

## Develop

Run the tests:

```sh
npm test
```

Run the Worker locally:

```sh
npx wrangler dev
```

The test suite covers generic and Tailscale payloads, invalid and stale signatures, future timestamps, oversized requests, excessive events, HTML escaping, control characters, partial delivery, missing configuration, and unsupported methods.

## License

MIT
