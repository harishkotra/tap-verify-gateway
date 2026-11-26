# TAP Verify Gateway

A drop-in reverse proxy that verifies TAP signatures at the edge before requests reach your API. Every request is checked against the Visa CLI registry (and Visa Agent Directory as fallback), with origin pinning, replay protection, policy enforcement, rate limiting, and decision logging.

## What it does

```
Agent (signed request) → TAP Gateway → Your API
                          ↓
                    Visa CLI Registry
                    (key lookup + verify)
```

Every incoming request must carry a `Signature` + `Signature-Input` header pair. The gateway:

1. **Parses** the signature headers
2. **Resolves** the keyid against the Visa CLI registry (with 60s cache)
3. **Verifies** the Ed25519 signature, origin, and timestamp
4. **Applies policy** — TRID allow/block, path allow/block, method allow
5. **Rate limits** per agent (configurable window + max)
6. **Injects headers** — `X-Agent-Id`, `X-Agent-Verified`, `X-Agent-TRID`, `X-Agent-Keyid`
7. **Logs** the decision (structured JSON)
8. **Forwards** to your upstream API

## Getting started

### 1. Install

```bash
cd tap-verify-gateway
npm install
cp .env.example .env
```

### 2. Configure

Edit `.env`:
- `UPSTREAM_URL` — your API's base URL
- `PUBLIC_ORIGIN` — the origin agents sign for
- `ACCEPTED_TRIDS` — comma-separated list of accepted TRIDs (empty = accept all)

### 3. Run

```bash
npm run dev
```

The gateway starts on `http://localhost:3000`. Health check:

```bash
curl http://localhost:3000/health
```

### 4. Test with a signed request

Use the [verify-example](https://app.visacli.sh/docs/quickstart.md#check-signed-requests) to generate a signed request, then:

```bash
curl -H "Signature: <sig>" -H "Signature-Input: <input>" http://localhost:3000/your-endpoint
```

### 5. Deploy

Docker:
```bash
docker build -t tap-verify-gateway .
docker run -p 3000:3000 -e UPSTREAM_URL=https://api.example.com -e PUBLIC_ORIGIN=https://api.example.com tap-verify-gateway
```

Or deploy to Cloudflare Workers, Vercel Edge, or any Node 22 host.

## Configuration

| Env var | Default | Description |
|---------|---------|-------------|
| `PORT` | 3000 | Listen port |
| `UPSTREAM_URL` | http://localhost:8080 | Your API base URL |
| `PUBLIC_ORIGIN` | https://app.visacli.sh | Origin agents sign for |
| `REGISTRY_ORIGIN` | https://auth.visacli.sh | Visa CLI registry |
| `DIRECTORY_ORIGIN` | https://agenticdirectory.visa.com | Visa Agent Directory |
| `ACCEPTED_TRIDS` | (empty = all) | Comma-separated TRID allow-list |
| `BLOCKED_TRIDS` | (empty) | Comma-separated TRID block-list |
| `ALLOWED_PATHS` | / | Comma-separated path prefixes |
| `BLOCKED_PATHS` | (empty) | Comma-separated blocked path prefixes |
| `ALLOWED_METHODS` | GET,POST,PUT,DELETE,PATCH,HEAD,OPTIONS | Allowed HTTP methods |
| `RATE_LIMIT_WINDOW_MS` | 60000 | Rate limit window (ms) |
| `RATE_LIMIT_MAX_REQUESTS` | 100 | Max requests per window per agent |
| `KEY_CACHE_TTL_SECONDS` | 60 | Key cache TTL (matches revocation window) |
| `LOG_DECISIONS` | true | Log verification decisions |

## Injected headers

Every forwarded request includes these headers for your upstream API:

| Header | Value |
|--------|-------|
| `X-Agent-Id` | The agent's key ID |
| `X-Agent-Verified` | `true` if owner passed card step |
| `X-Agent-TRID` | The agent's Token Requestor ID |
| `X-Agent-Keyid` | The signing key ID |
| `X-RateLimit-Remaining` | Remaining requests in window |
| `X-RateLimit-Reset` | Rate limit reset timestamp |

## Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/health` | None | Health check |
| GET | `/metrics` | None | Uptime, memory, cache size |
| `*` | `/*` | TAP Signature | Proxied to upstream |

## Architecture

```
src/
├── index.ts          # Entry point
├── server.ts         # Hono server + middleware + proxy
├── verifier.ts       # TAP signature verification
├── policy.ts         # Policy engine (TRIDs, paths, methods)
├── rate-limiter.ts   # Per-agent rate limiting
├── db.ts             # Postgres connection (decision log)
└── types.ts          # Shared TypeScript interfaces
```

## License

MIT

## Links

- [Visa CLI Docs](https://app.visacli.sh/docs)
- [Verify a signed request](https://app.visacli.sh/docs/verify-a-signed-request.md)
- [Verifier code](https://app.visacli.sh/docs/verifier-code.md)
- [Trusted Agent Protocol Spec](https://developer.visa.com/docs/trusted-agent-protocol/trusted-agent-protocol-specifications)
---

Built by [Harish Kotra](https://harishkotra.me) · [Checkout my other builds](https://dailybuild.xyz)
