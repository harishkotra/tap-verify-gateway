export interface VerificationDecision {
  ok: boolean
  reason?: string
  agentId?: string
  agentKeyid?: string
  trid?: string
  agentType?: string
  verified?: boolean
  error?: string
  latencyMs?: number
}

export interface GatewayConfig {
  pinnedOrigin: string
  registryOrigin: string
  directoryOrigin?: string
  acceptedTrids: string[]
  allowedPaths: string[]
  blockedPaths: string[]
  rateLimitWindowMs: number
  rateLimitMaxRequests: number
  keyCacheTtlSeconds: number
  logDecisions: boolean
}

export interface RateLimitEntry {
  count: number
  resetAt: number
}

export interface DecisionLogEntry {
  agentKeyid?: string
  agentId?: string
  path: string
  method: string
  decision: 'allow' | 'deny' | 'unavailable'
  reason?: string
  trid?: string
  latencyMs?: number
  createdAt: Date
}