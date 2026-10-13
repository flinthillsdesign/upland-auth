// The fail-closed authorization gate. Every app composes its route checks
// from these primitives. The lib stays framework-agnostic — it returns
// Decisions; each app translates Decisions into its own HTTP response shape.
//
// The gate enforces, in order:
//   1. A valid JWT exists (verifyJWT already checked signature/exp/iat/shape)
//   2. For service tokens: only allowed if the caller passed allowService
//   3. For human tokens: token_invalid_before hasn't moved past iat
//   4. For human tokens: superadmin bypasses app-access; otherwise an
//      access row must exist for (sub, app)
//
// Sequencing note: `getUser` and `getAccess` are launched in parallel
// for non-service tokens — Turso roundtrips dominate per-request latency,
// and the superadmin-bypass case (small fraction of requests) pays one
// wasted access lookup in exchange for ~30-100ms saved on every staff
// request. Net positive.

import type {
  AuthPayload,
  AuthStorage,
  HumanPayload,
  UserRecord,
} from "./types"
import { SERVICE_AUD } from "./types"

// Internal helper result. Named interface (not inline) so oxfmt doesn't
// collapse the type literal in the helper's return type — same workaround
// as the Decision* interfaces below.
interface RevocationOk {
  ok: true
  user: UserRecord
}

// Tagged union expressed as interfaces (not inline object type literals)
// because oxfmt's default style strips separators from inline literals
// when they fit on one line, producing invalid TS like
// `{ ok: true auth: AuthPayload }`. Interfaces force one property per line.
export interface DecisionOk {
  ok: true
  auth: AuthPayload
}

export interface DecisionFail {
  ok: false
  status: 401 | 403
  reason: string
}

export type Decision = DecisionOk | DecisionFail

export interface CheckOptions {
  // App slug for the access-row check. Required for human callers.
  app: string
  // Storage abstraction — one prop instead of two callbacks.
  storage: AuthStorage
  // Whether to admit service tokens (aud === SERVICE_AUD). Default false:
  // routes are human-only unless they opt in. Service tokens skip the
  // user/access checks since they have no user record.
  allowService?: boolean
}

export interface SuperadminOptions {
  storage: AuthStorage
  // Service tokens on superadmin routes are almost never what you want —
  // admin actions should be human-initiated. Left as an option for the
  // rare cross-app admin case but defaults to false.
  allowService?: boolean
}

// Reason strings used in DecisionFail. Exported as constants so consumers
// switching on them don't have to match on a free-text string.
const REASON_NO_AUTH = "Authentication required"
const REASON_SERVICE_REJECTED = "Service tokens not allowed on this route"
const REASON_NO_ACCESS = "No access to this app"
const REASON_NO_ROLE = "Token has no valid role"
const REASON_NO_USER = "User no longer exists"
const REASON_REVOKED = "Session invalidated"
const REASON_SUPERADMIN_ONLY = "Superadmin only"

// Service-token branch in both gates was byte-identical; extracted so
// future hardening (rate limits, audit-log writes) applies to both.
// Returns null when the token isn't a service token (caller continues).
function serviceTokenDecision(
  auth: AuthPayload,
  allow: boolean,
): Decision | null {
  if (!("aud" in auth) || auth.aud !== SERVICE_AUD) return null
  if (allow) return { ok: true, auth }
  return { ok: false, status: 403, reason: REASON_SERVICE_REJECTED }
}

// Live-revocation block (token_invalid_before vs iat) was byte-identical
// in both gates. Returns the user record on success or a failure Decision.
// Fail-closed on malformed token_invalid_before: an unparseable date
// (NaN cutoff) is treated as "invalidated" rather than admitted.
async function liveRevocationCheck(
  auth: HumanPayload,
  storage: AuthStorage,
): Promise<RevocationOk | DecisionFail> {
  const user = await storage.getUser(auth.sub)
  if (!user) return { ok: false, status: 401, reason: REASON_NO_USER }
  if (user.token_invalid_before) {
    // Rounded UP: iat is whole seconds, so a token minted earlier in the
    // same second as the revocation must not survive it. A login in that
    // same second is turned away too; logging in again a moment later works.
    const cutoff = Math.ceil(
      new Date(user.token_invalid_before).getTime() / 1000,
    )
    if (!Number.isFinite(cutoff)) {
      // Malformed cutoff (NaN). Fail-closed — better to log the user out
      // and force re-auth than admit on a date-parse error.
      return { ok: false, status: 401, reason: REASON_REVOKED }
    }
    if (auth.iat < cutoff) {
      return { ok: false, status: 401, reason: REASON_REVOKED }
    }
  }
  return { ok: true, user }
}

// Composite gate. Returns ok=true with the verified auth, or ok=false
// with the response status and a short reason string. Never throws.
export async function checkAccess(
  auth: AuthPayload | null,
  opts: CheckOptions,
): Promise<Decision> {
  if (!auth) return { ok: false, status: 401, reason: REASON_NO_AUTH }

  const svc = serviceTokenDecision(auth, opts.allowService === true)
  if (svc) return svc

  // Past the service branch, auth is a HumanPayload by elimination.
  // (verifyJWT guarantees one shape or the other; the above check ruled
  // out service. TS doesn't narrow across the helper boundary, so we
  // re-assert it explicitly here.)
  const human = auth as HumanPayload

  // Role was already validated at the verify boundary, but the
  // discriminated union doesn't survive the helper call — TS sees
  // role: Role | undefined here. Re-check defensively; this is a 403
  // (authenticated but not authorized), not 401.
  if (human.role !== "superadmin" && human.role !== "staff") {
    return { ok: false, status: 403, reason: REASON_NO_ROLE }
  }

  // Parallelize the two awaits: in the staff case both are needed, in
  // the superadmin case we throw away the access result but the wall
  // time is the longer of the two. Net win on every staff request, tiny
  // tax on every superadmin request.
  const [revocation, access] = await Promise.all([
    liveRevocationCheck(human, opts.storage),
    opts.storage.getAccess(human.sub, opts.app),
  ])
  if (!revocation.ok) return revocation

  // App access. Superadmins bypass; everyone else needs a row.
  // Generic "No access to this app" reason — the app slug is omitted
  // deliberately so a 403 response to a probing caller doesn't enumerate
  // which apps the principal doesn't have access to.
  if (revocation.user.role !== "superadmin" && !access) {
    return { ok: false, status: 403, reason: REASON_NO_ACCESS }
  }

  return { ok: true, auth }
}

// Convenience: superadmin-only routes. Use for /api/users and other
// admin surfaces. Service tokens are rejected unless explicitly allowed
// (rare for admin endpoints).
export async function checkSuperadmin(
  auth: AuthPayload | null,
  opts: SuperadminOptions,
): Promise<Decision> {
  if (!auth) return { ok: false, status: 401, reason: REASON_NO_AUTH }

  const svc = serviceTokenDecision(auth, opts.allowService === true)
  if (svc) return svc

  const human = auth as HumanPayload
  // Token-level role check first (cheap, no DB hit).
  if (human.role !== "superadmin") {
    return { ok: false, status: 403, reason: REASON_SUPERADMIN_ONLY }
  }

  const revocation = await liveRevocationCheck(human, opts.storage)
  if (!revocation.ok) return revocation

  // DB-level role check — token says superadmin, but the DB is the
  // source of truth in case the user was downgraded after the token
  // was minted.
  if (revocation.user.role !== "superadmin") {
    return { ok: false, status: 403, reason: REASON_SUPERADMIN_ONLY }
  }

  return { ok: true, auth }
}
