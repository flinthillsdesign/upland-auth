// Shared types and constants for @upland/auth. See README and the auth
// philosophy doc (upland-odin repo) for the model these encode.

// Single source of truth for the service-token discriminator. Hardcoding
// the literal string in multiple files is exactly how the old auth.ts
// copies drifted into security gaps; one wrong character in one place
// would have created a permanent escalation path.
export const SERVICE_AUD = "service"
export const SERVICE_SUB_PREFIX = "service-"

// The two human roles in the unified model — and only two. `manager` is
// removed; `editor` is renamed to `staff` (see philosophy doc decision #1).
export type Role = "superadmin" | "staff"

// Discriminated union: a token is EITHER a human payload OR a service
// payload. Humans carry role+name; services carry aud and no role. The
// verifier enforces this shape at the wire boundary (jwt.ts), so a token
// reaching the gate is guaranteed to be one shape or the other —
// consumers narrow via `isService(auth)` (type predicate) and the
// compiler then knows which fields are safe to read.
export interface HumanPayload {
  sub: string
  role: Role
  name: string
  iat: number
  exp?: number
}

export interface ServicePayload {
  // Service callers identify themselves as "service-<name>" — the prefix
  // is enforced at mint and at verify.
  sub: string
  aud: typeof SERVICE_AUD
  iat: number
  exp?: number
}

export type AuthPayload = HumanPayload | ServicePayload

// Minimal user record the lib needs to honor live revocation
// (token_invalid_before). Apps return this shape from their storage layer.
// Returning null means "no such user, treat as invalid token."
export interface UserRecord {
  sub: string
  role: Role
  token_invalid_before: string | null
}

// Minimal per-app access row. The lib only cares about row existence
// (binary access) and the optional `permissions` JSON for capability flags.
// Returning null from getAccess means "no row, no access" (fail-closed).
export interface AppAccessRow {
  user_id: string
  app: string
  permissions: string | null
}

// Single AuthStorage abstraction the lib needs. Bundling getUser+getAccess
// behind one interface keeps CheckOptions clean and lets consumers
// implement the contract once at module load instead of spreading two
// callbacks at every route gate.
export interface AuthStorage {
  getUser(sub: string): Promise<UserRecord | null>
  getAccess(sub: string, app: string): Promise<AppAccessRow | null>
}

// HTTP header map. Renamed from `Headers` to avoid colliding with the
// global Fetch API `Headers` type (Node 22+ ships it via undici).
export type HttpHeaders = Record<string, string | string[] | undefined>
