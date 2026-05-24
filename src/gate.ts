// The fail-closed authorization gate. Every app composes its route checks
// from these primitives. The lib stays framework-agnostic — it returns
// Decisions; each app translates Decisions into its own HTTP response shape.
//
// The gate enforces, in order:
//   1. A valid JWT exists (verifyJWT already checked signature/exp/iat/sub)
//   2. For human tokens: token_invalid_before hasn't moved past iat
//   3. For human tokens: superadmin bypasses app-access; otherwise an
//      access row must exist for (sub, app)
//   4. For service tokens: only allowed if the caller passed allowService

import type { AuthPayload, GetAccess, GetUser } from "./types"

// Tagged union expressed as interfaces (not inline object type literals).
// oxfmt's default style strips separators (both `;` and `,`) from inline
// type literals when they fit on one line, producing invalid TS like
// `{ ok: true auth: AuthPayload }`. Interfaces force one property per line
// and don't trip that rewriter — the only oxfmt-safe shape for this.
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
  // Storage callbacks the app provides.
  getUser: GetUser
  getAccess: GetAccess
  // Whether to admit service tokens (aud === "service"). Default false:
  // routes are human-only unless they opt in. Service tokens skip the
  // user/access checks since they have no user record.
  allowService?: boolean
}

export interface SuperadminOptions {
  getUser: GetUser
  allowService?: boolean
}

// The composite gate. Returns ok=true with the verified auth, or ok=false
// with the response status and a short reason string.
export async function checkAccess(
  auth: AuthPayload | null,
  opts: CheckOptions,
): Promise<Decision> {
  if (!auth)
    return { ok: false, status: 401, reason: "Authentication required" }

  // Service tokens: their identity check ended with verifyJWT. They never
  // have a users row, so token_invalid_before doesn't apply. They're
  // admitted only if the route opted in.
  if (auth.aud === "service") {
    if (opts.allowService === true) return { ok: true, auth }
    return {
      ok: false,
      status: 403,
      reason: "Service tokens not allowed on this route",
    }
  }

  // Human tokens: must carry a role.
  if (auth.role !== "superadmin" && auth.role !== "staff") {
    return { ok: false, status: 401, reason: "Token has no valid role" }
  }

  // Live revocation: if token_invalid_before is set and the token's iat
  // predates it, the user changed password / had access revoked /
  // logged out everywhere between issuance and now.
  const user = await opts.getUser(auth.sub)
  if (!user) return { ok: false, status: 401, reason: "User no longer exists" }
  if (user.token_invalid_before) {
    const cutoff = Math.floor(
      new Date(user.token_invalid_before).getTime() / 1000,
    )
    if (Number.isFinite(cutoff) && auth.iat < cutoff) {
      return { ok: false, status: 401, reason: "Session invalidated" }
    }
  }

  // App access. Superadmins bypass; everyone else needs a row.
  if (user.role !== "superadmin") {
    const access = await opts.getAccess(auth.sub, opts.app)
    if (!access)
      return { ok: false, status: 403, reason: `No access to ${opts.app}` }
  }

  return { ok: true, auth }
}

// Convenience: require a route to be superadmin-only. Use this for
// /api/users and other admin surfaces. Service tokens are rejected unless
// the caller explicitly opts in (which is rare for admin endpoints).
export async function checkSuperadmin(
  auth: AuthPayload | null,
  opts: SuperadminOptions,
): Promise<Decision> {
  if (!auth)
    return { ok: false, status: 401, reason: "Authentication required" }
  if (auth.aud === "service") {
    if (opts.allowService === true) return { ok: true, auth }
    return {
      ok: false,
      status: 403,
      reason: "Service tokens not allowed on this route",
    }
  }
  if (auth.role !== "superadmin") {
    return { ok: false, status: 403, reason: "Superadmin only" }
  }
  // Still honor token_invalid_before for superadmins.
  const user = await opts.getUser(auth.sub)
  if (!user) return { ok: false, status: 401, reason: "User no longer exists" }
  if (user.token_invalid_before) {
    const cutoff = Math.floor(
      new Date(user.token_invalid_before).getTime() / 1000,
    )
    if (Number.isFinite(cutoff) && auth.iat < cutoff) {
      return { ok: false, status: 401, reason: "Session invalidated" }
    }
  }
  if (user.role !== "superadmin") {
    return { ok: false, status: 403, reason: "Superadmin only" }
  }
  return { ok: true, auth }
}
