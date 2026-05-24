// Role helpers. The unified model has exactly two human roles —
// `superadmin` (administers the tooling) and `staff` (normal employee).
// Service tokens have no role; they're identified by `aud: SERVICE_AUD`.
//
// All helpers return plain `boolean`. TS type predicates (`auth is
// ServicePayload`) would be nicer for narrowing but oxfmt strips the
// predicate from the return type. To narrow inside consumer code, use
// the structural check directly:
//
//   if ("aud" in auth) {
//     // auth: ServicePayload
//   } else {
//     // auth: HumanPayload
//   }

import type { AuthPayload, Role } from "./types"
import { SERVICE_AUD } from "./types"

export function isSuperadmin(auth: AuthPayload | null | undefined): boolean {
  return !!auth && !("aud" in auth) && auth.role === "superadmin"
}

export function isStaff(auth: AuthPayload | null | undefined): boolean {
  // `staff` is the non-admin tier; superadmins are NOT staff.
  // (Routes that want "any authenticated employee" should use isTeam.)
  return !!auth && !("aud" in auth) && auth.role === "staff"
}

export function isService(auth: AuthPayload | null | undefined): boolean {
  return !!auth && "aud" in auth && auth.aud === SERVICE_AUD
}

// Any authenticated human (superadmin OR staff). Matches the vocabulary
// scheduler/odin already use via the old `isTeam` helper — keep the name
// so adoption is a single import-path change at every call site.
export function isTeam(auth: AuthPayload | null | undefined): boolean {
  if (!auth || "aud" in auth) return false
  return auth.role === "superadmin" || auth.role === "staff"
}

// Compatibility shim: matches the old `hasRole(auth, ...roles)` shape
// used 30+ times across scheduler/odin/inquiries. Lets consumers migrate
// the import without rewriting every call site at once. Service tokens
// never satisfy any role check (they have no role) — this is intentional;
// callers wanting service tokens should use allowService on the gate.
export function hasRole(
  auth: AuthPayload | null | undefined,
  ...roles: Role[]
): boolean {
  if (!auth || "aud" in auth) return false
  return roles.includes(auth.role)
}
