import { Hono } from 'hono'
import type { Context } from 'hono'
import { db } from './db.js'
import { verifyRequest, createVerifierMiddleware } from './verifier.js'
import { loadPolicy, checkPolicy } from './policy.js'
import { RateLimiter } from './rate-limiter.js'

const app = new Hono()

const ENV = {
  REGISTRY_ORIGIN: process.env.REGISTRY_ORIGIN || 'https://auth.visacli.sh',
  DIRECTORY_ORIGIN: process.env.DIRECTORY_ORIGIN || 'https://agenticdirectory.visa.com',
  PINNED_ORIGIN: process.env.PUBLIC_ORIGIN || 'https://app.visacli.sh',
  ACCEPTED_TRIDS: (process.env.ACCEPTED_TRIDS || '').split(',').filter(Boolean),
  UPSTREAM_URL: process.env.UPSTREAM_URL || 'http://localhost:8080',
  PORT: Number(process.env.PORT) || 3000,
}

const policy = loadPolicy()
const rateLimiter = new RateLimiter(policy.rateLimitWindowMs, policy.rateLimitMaxRequests)
const keyCache = new Map<string, { key: any; expiresAt: number }>()

// Cleanup rate limiter every minute
setInterval(() => rateLimiter.cleanup(), 60000)

// Health check (public, no verification)
app.get('/health', (c: Context) =>
  c.json({ status: 'ok', timestamp: new Date().toISOString(), version: '0.1.0' })
)

// Metrics endpoint (public)
app.get('/metrics', (c: Context) => {
  return c.json({
    uptime: process.uptime(),
    memory: process.memoryUsage(),
    cacheSize: keyCache.size,
  })
})

// Verification middleware for all other routes
app.use('*', async (c: Context, next: () => Promise<void>) => {
  // Skip health and metrics
  if (c.req.path === '/health' || c.req.path === '/metrics') {
    await next()
    return
  }

  const signatureHeader = c.req.header('Signature')
  const signatureInputHeader = c.req.header('Signature-Input')

  if (!signatureHeader || !signatureInputHeader) {
    return c.json({
      code: 'invalid_request',
      detail: 'Missing Signature or Signature-Input header',
      fix: 'Provide both Signature and Signature-Input headers',
      turn: 'client',
    }, 400)
  }

  const start = Date.now()
  const decision = await verifyRequest(
    new URLSearchParams(signatureHeader),
    new URLSearchParams(signatureInputHeader),
    ENV.PINNED_ORIGIN,
    ENV.REGISTRY_ORIGIN,
    ENV.ACCEPTED_TRIDS,
    keyCache,
  )

  c.set('tapVerification', decision)

  // Decision logging
  if (process.env.LOG_DECISIONS !== 'false') {
    console.log(JSON.stringify({
      type: 'decision',
      agentKeyid: decision.agentKeyid,
      path: c.req.path,
      method: c.req.method,
      decision: decision.ok ? 'allow' : 'deny',
      reason: decision.reason,
      trid: decision.trid,
      latencyMs: decision.latencyMs,
      timestamp: new Date().toISOString(),
    }))
  }

  if (!decision.ok) {
    return c.json({
      code: 'verification_failed',
      detail: decision.reason || 'verification failed',
      fix: decision.error || 'fix the signature',
      turn: 'client',
    }, 401)
  }

  // Policy check
  const policyResult = checkPolicy(policy, decision, c.req.path, c.req.method)
  if (!policyResult.allowed) {
    return c.json({
      code: 'policy_denied',
      detail: policyResult.reason || 'policy denied',
      fix: 'Check your policy configuration',
      turn: 'client',
    }, 403)
  }

  // Rate limiting
  const rateLimitKey = decision.agentKeyid || c.req.header('x-forwarded-for') || 'anonymous'
  const rateResult = rateLimiter.check(rateLimitKey)
  if (!rateResult.allowed) {
    return c.json({
      code: 'rate_limited',
      detail: 'Rate limit exceeded',
      fix: `Retry after ${Math.ceil((rateResult.resetAt - Date.now()) / 1000)}s`,
      turn: 'client',
    }, 429, {
      'Retry-After': String(Math.ceil((rateResult.resetAt - Date.now()) / 1000)),
      'X-RateLimit-Remaining': '0',
      'X-RateLimit-Reset': String(rateResult.resetAt),
    })
  }

  // Inject headers for downstream
  c.req.raw.headers.set('X-Agent-Id', decision.agentId || '')
  c.req.raw.headers.set('X-Agent-Verified', String(decision.verified || false))
  c.req.raw.headers.set('X-Agent-TRID', decision.trid || '')
  c.req.raw.headers.set('X-Agent-Keyid', decision.agentKeyid || '')
  c.req.raw.headers.set('X-RateLimit-Remaining', String(rateResult.remaining))
  c.req.raw.headers.set('X-RateLimit-Reset', String(rateResult.resetAt))

  await next()
})

// Proxy to upstream
app.all('*', async (c: Context) => {
  const upstreamUrl = new URL(c.req.path + (c.req.url.includes('?') ? '?' + c.req.url.split('?')[1] : ''), ENV.UPSTREAM_URL)

  try {
    const response = await fetch(upstreamUrl.toString(), {
      method: c.req.method,
      headers: c.req.raw.headers,
      body: c.req.method !== 'GET' && c.req.method !== 'HEAD' ? await c.req.arrayBuffer() : undefined,
    })

    // Forward response headers
    const headers = new Headers(response.headers)
    headers.set('X-Gateway', 'tap-verify-gateway')

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    })
  } catch (error) {
    return c.json({
      code: 'upstream_error',
      detail: `Failed to reach upstream: ${error}`,
      fix: 'Check UPSTREAM_URL configuration',
      turn: 'server',
    }, 502)
  }
})

export default app