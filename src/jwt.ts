// JWT primitives. Single signing secret across the suite (one env var,
// rotate-rarely-and-redeploy per the philosophy doc).
//
// Two hardening choices vs the original copied auth.ts:
//   1. algorithm is pinned to HS256 on both sign and verify, so an
//      attacker who somehow injects an `alg` header can't downgrade or
//      use an asymmetric-key trick (jsonwebtoken already defaults to the
//      HS256/HS384/HS512 family for string secrets — pinning makes it
//      explicit and adds a regression guard via tests).
//   2. The payload shape is enforced at the verify boundary, not by every
//      gate that reads it. A token carrying both `role` and `aud:"service"`
//      is rejected; a service token without the SERVICE_SUB_PREFIX is
//      rejected; an unknown `aud` is rejected. The "frozen contract" of
//      the philosophy doc is now a runtime invariant, not a doc promise.

import jwt from "jsonwebtoken"
import type { AuthPayload, HumanPayload, Role, ServicePayload } from "./types"
import { SERVICE_AUD, SERVICE_SUB_PREFIX } from "./types"

const HUMAN_EXPIRY = "7d"
// Service tokens are minted per call; long-lived service JWTs would be a
// permanent attack surface if exfiltrated from app env.
const SERVICE_EXPIRY = "5m"

// Pinned algorithm. Both sign and verify use this; a token signed with
// HS384/HS512 (even with the right secret) is rejected by verify so the
// contract stays narrow.
const ALGORITHM = "HS256" as const

const DEV_SECRET_SENTINEL = "dev-secret-change-me"
// Below this length the secret is almost certainly a placeholder ("x",
// "secret", a forgotten test value). 32 chars is the standard floor for
// HS256 (matches the HMAC block size).
const MIN_SECRET_LENGTH = 32

// Module-scoped — survives one process, fires once. globalThis works too
// but is for cross-realm coordination (vm contexts, workers) which isn't
// in play here.
let devSecretWarned = false
let weakSecretWarned = false

function getSecret(): string {
  return process.env.JWT_SECRET || DEV_SECRET_SENTINEL
}

// Caller passes the secret it already read, so we don't double-fetch env.
function warnOnSuspectSecret(secret: string): void {
  if (
    !devSecretWarned &&
    secret === DEV_SECRET_SENTINEL &&
    process.env.NODE_ENV === "production"
  ) {
    devSecretWarned = true
    console.warn(
      "[upland-auth] JWT_SECRET not set in production — using dev fallback. Tokens are not secure.",
    )
  }
  if (
    !weakSecretWarned &&
    secret !== DEV_SECRET_SENTINEL &&
    secret.length < MIN_SECRET_LENGTH &&
    process.env.NODE_ENV === "production"
  ) {
    weakSecretWarned = true
    console.warn(
      `[upland-auth] JWT_SECRET is shorter than ${MIN_SECRET_LENGTH} chars — likely a placeholder. Tokens are signed but weakly.`,
    )
  }
}

// Mint a human JWT. Always sets iat (jsonwebtoken default) — the verifier
// enforces iat unconditionally.
export function createJWT(payload: {
  sub: string
  role: Role
  name: string
}): string {
  const secret = getSecret()
  warnOnSuspectSecret(secret)
  return jwt.sign(
    { sub: payload.sub, role: payload.role, name: payload.name },
    secret,
    { expiresIn: HUMAN_EXPIRY, algorithm: ALGORITHM },
  )
}

// Mint a service token. `callerName` is normalized to "service-<name>".
// Audience is enforced at verify; pinning it at sign too makes the
// contract self-documenting in any token-decoder tool.
export function createServiceToken(callerName: string): string {
  const secret = getSecret()
  warnOnSuspectSecret(secret)
  const sub = callerName.startsWith(SERVICE_SUB_PREFIX)
    ? callerName
    : `${SERVICE_SUB_PREFIX}${callerName}`
  return jwt.sign({ sub }, secret, {
    expiresIn: SERVICE_EXPIRY,
    algorithm: ALGORITHM,
    audience: SERVICE_AUD,
  })
}

// Shape gate at the verify boundary. Any token reaching `gate.ts` is
// guaranteed to be a HumanPayload OR a ServicePayload — nothing in
// between. Returning null for any deviation keeps the gate code simple.
function coerceToAuthPayload(decoded: unknown): AuthPayload | null {
  if (!decoded || typeof decoded !== "object") return null
  const d = decoded as Record<string, unknown>
  if (typeof d.iat !== "number") return null
  if (typeof d.sub !== "string" || d.sub.length === 0) return null

  const hasAud = "aud" in d && d.aud !== undefined
  const hasRole = "role" in d && d.role !== undefined

  // Service token: aud === SERVICE_AUD, no role, sub starts with the
  // service prefix. A token claiming aud:"service" but with a non-service
  // sub is rejected — that's the audit trail of the philosophy doc
  // saying service identity is encoded in sub, not just aud.
  if (hasAud) {
    if (d.aud !== SERVICE_AUD) return null
    if (hasRole) return null
    if (!d.sub.startsWith(SERVICE_SUB_PREFIX)) return null
    const out: ServicePayload = {
      sub: d.sub,
      aud: SERVICE_AUD,
      iat: d.iat,
    }
    if (typeof d.exp === "number") out.exp = d.exp
    return out
  }

  // Human token: must carry a valid role and a name. No aud.
  if (d.role !== "superadmin" && d.role !== "staff") return null
  if (typeof d.name !== "string") return null
  const out: HumanPayload = {
    sub: d.sub,
    role: d.role,
    name: d.name,
    iat: d.iat,
  }
  if (typeof d.exp === "number") out.exp = d.exp
  return out
}

// Verify and decode a token. Returns null on any failure (bad signature,
// expired, malformed, wrong algorithm, or shape that doesn't match the
// frozen contract). Never throws.
export function verifyJWT(token: string): AuthPayload | null {
  try {
    // algorithms pinned — a token signed with HS384/HS512 (even with the
    // right secret) is rejected. Pre-empts an attacker minting a token
    // with a different alg if a future jsonwebtoken default changes.
    const decoded = jwt.verify(token, getSecret(), { algorithms: [ALGORITHM] })
    return coerceToAuthPayload(decoded)
  } catch {
    // We deliberately collapse all failure modes (expired, bad sig,
    // malformed, wrong alg) to null — externally observable behavior is
    // uniform. If you need internal categorization for security logging,
    // wrap this call in your consumer code; we don't log here because
    // the lib has no logger contract with the app.
    return null
  }
}
