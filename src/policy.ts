import { z } from 'zod'

export const PolicySchema = z.object({
  allowedTrids: z.array(z.string()).default([]),
  blockedTrids: z.array(z.string()).default([]),
  allowedPaths: z.array(z.string()).default(['/']),
  blockedPaths: z.array(z.string()).default([]),
  allowedMethods: z.array(z.string()).default(['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']),
  rateLimitWindowMs: z.number().default(60000),
  rateLimitMaxRequests: z.number().default(100),
})

export type Policy = z.infer<typeof PolicySchema>

export function loadPolicy(): Policy {
  const raw = {
    allowedTrids: (process.env.ACCEPTED_TRIDS || '').split(',').filter(Boolean),
    blockedTrids: (process.env.BLOCKED_TRIDS || '').split(',').filter(Boolean),
    allowedPaths: (process.env.ALLOWED_PATHS || '/').split(',').filter(Boolean),
    blockedPaths: (process.env.BLOCKED_PATHS || '').split(',').filter(Boolean),
    allowedMethods: (process.env.ALLOWED_METHODS || 'GET,POST,PUT,DELETE,PATCH,HEAD,OPTIONS').split(',').filter(Boolean),
    rateLimitWindowMs: Number(process.env.RATE_LIMIT_WINDOW_MS) || 60000,
    rateLimitMaxRequests: Number(process.env.RATE_LIMIT_MAX_REQUESTS) || 100,
  }
  return PolicySchema.parse(raw)
}

export function checkPolicy(policy: Policy, decision: any, path: string, method: string): { allowed: boolean; reason?: string } {
  // Check TRID
  if (policy.allowedTrids.length > 0 && decision.trid && !policy.allowedTrids.includes(decision.trid)) {
    return { allowed: false, reason: `TRID ${decision.trid} not in allowed list` }
  }
  if (policy.blockedTrids.length > 0 && decision.trid && policy.blockedTrids.includes(decision.trid)) {
    return { allowed: false, reason: `TRID ${decision.trid} is blocked` }
  }

  // Check path
  const pathAllowed = policy.allowedPaths.some(p => path.startsWith(p))
  if (!pathAllowed) {
    return { allowed: false, reason: `Path ${path} not in allowed paths` }
  }
  if (policy.blockedPaths.some(p => path.startsWith(p))) {
    return { allowed: false, reason: `Path ${path} is blocked` }
  }

  // Check method
  if (!policy.allowedMethods.includes(method.toUpperCase())) {
    return { allowed: false, reason: `Method ${method} not allowed` }
  }

  return { allowed: true }
}