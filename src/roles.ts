// Role helpers. The unified model has exactly two human roles —
// `superadmin` (administers the tooling) and `staff` (normal employee).
// Service tokens have no role; they're identified by `aud: "service"`.

import type { AuthPayload } from "./types"

export function isSuperadmin(auth: AuthPayload | null | undefined): boolean {
  return auth?.role === "superadmin"
}

export function isStaff(auth: AuthPayload | null | undefined): boolean {
  // `staff` is the non-admin tier; superadmins are NOT staff.
  // (Routes that want "any human" should use isHuman.)
  return auth?.role === "staff"
}

export function isService(auth: AuthPayload | null | undefined): boolean {
  return auth?.aud === "service"
}

// Any authenticated human (either tier). Most app-level routes want this.
export function isHuman(auth: AuthPayload | null | undefined): boolean {
  return auth?.role === "superadmin" || auth?.role === "staff"
}
