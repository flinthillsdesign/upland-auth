// JWT primitives. Single signing secret across the suite (one env var,
// rotate-rarely-and-redeploy per the philosophy doc). Lazy secret read so a
// rolling deploy doesn't cache a stale value across re-bundling.

import jwt from "jsonwebtoken"
import type { AuthPayload, Role } from "./types"

// Default expiry: 7 days for human tokens, 5 minutes for service tokens.
// Service tokens are minted per call; long-lived service JWTs would create
// a permanent attack surface if leaked from app env.
const HUMAN_EXPIRY = "7d"
const SERVICE_EXPIRY = "5m"

const DEV_SECRET_SENTINEL = "dev-secret-change-me"

// Read secret at call time, not module load. During a deploy that bumps
// JWT_SECRET, a long-lived process would otherwise keep signing/verifying
// with the old value until restart.
function getSecret(): string {
  return process.env.JWT_SECRET || DEV_SECRET_SENTINEL
}

// Loud warning in non-dev environments when the fallback sentinel is in
// effect — silent fallback is exactly how production deploys end up
// signing tokens with "dev-secret-change-me".
function warnIfDevSecret(): void {
  if (
    getSecret() === DEV_SECRET_SENTINEL &&
    process.env.NODE_ENV === "production"
  ) {
    // Once-per-process warning is enough; jsonwebtoken errors will surface
    // any real downstream verification mismatch.
    if (!(globalThis as any).__upland_auth_dev_secret_warned) {
      ;(globalThis as any).__upland_auth_dev_secret_warned = true
      console.warn(
        "[upland-auth] JWT_SECRET not set in production — using dev fallback. Tokens are not secure.",
      )
    }
  }
}

// Mint a human JWT carrying the frozen payload shape: {sub, role, name}.
// Always sets iat (jsonwebtoken does this by default) — the verifier
// enforces iat unconditionally.
export function createJWT(payload: {
  sub: string
  role: Role
  name: string
}): string {
  warnIfDevSecret()
  return jwt.sign(
    { sub: payload.sub, role: payload.role, name: payload.name },
    getSecret(),
    {
      expiresIn: HUMAN_EXPIRY,
    },
  )
}

// Mint a service token. Carries {sub: "service-<name>", aud: "service"} —
// no role. Routes that allow service callers opt in via allowService();
// human-only routes reject any token with aud === "service".
export function createServiceToken(callerName: string): string {
  warnIfDevSecret()
  const sub = callerName.startsWith("service-")
    ? callerName
    : `service-${callerName}`
  return jwt.sign({ sub, aud: "service" }, getSecret(), {
    expiresIn: SERVICE_EXPIRY,
  })
}

// Verify and decode a token. Returns null on any failure (expired, bad
// signature, malformed, missing iat). Never throws.
export function verifyJWT(token: string): AuthPayload | null {
  try {
    const decoded = jwt.verify(token, getSecret()) as any
    // iat is the one claim the philosophy doc says must always be present:
    // it's what token_invalid_before compares against for live revocation.
    // jsonwebtoken sets iat by default but a hand-crafted token could omit it.
    if (typeof decoded?.iat !== "number") return null
    if (typeof decoded?.sub !== "string") return null
    return decoded as AuthPayload
  } catch {
    return null
  }
}
