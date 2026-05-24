// Shared types for @upland/auth. See README and the auth philosophy doc
// (upland-odin repo) for the model these encode.

// The frozen JWT payload shape. Every Upland app — old, new, service — uses
// exactly this shape after the cutover. `sub` is the user id (JWT spec
// subject claim). `role` is the global role; absent for service tokens.
// `aud` distinguishes service tokens from human tokens.
export type Role = "superadmin" | "staff"

export type AuthPayload = {
  sub: string // user id, or "service-<name>" for service tokens
  role?: Role // absent for service tokens
  name?: string
  aud?: "service" | string // service tokens carry "service"; absent for users
  iat: number
  exp?: number
}

// Minimal user record the lib needs to honor live revocation
// (token_invalid_before). Apps return this shape from their storage layer.
export type UserRecord = {
  sub: string
  role: Role
  token_invalid_before: string | null
}

// Minimal per-app access row. The lib only cares about row existence
// (binary access) and the optional `permissions` JSON for capability flags.
export type AppAccessRow = {
  user_id: string
  app: string
  permissions: string | null
}

// Storage callbacks an app provides. The lib never touches the DB itself.
// Returning null from getUser means "no such user, treat as invalid token."
// Returning null from getAccess means "no row, no access" (fail-closed).
export type GetUser = (sub: string) => Promise<UserRecord | null>
export type GetAccess = (
  sub: string,
  app: string,
) => Promise<AppAccessRow | null>
