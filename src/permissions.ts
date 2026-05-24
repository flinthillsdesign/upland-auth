// Defensive permission reads. The `permissions` column on user_app_access
// is TEXT (JSON) and nullable; a flag may be absent in the JSON; the JSON
// itself may be malformed if hand-edited. Every accessor returns a safe
// default (false / absent) on any of those conditions.
//
// This is the second half of the Q5 schema-coordination answer: a
// dependent app that picks up a new lib version expecting a flag the live
// schema/data doesn't have yet gets `false`, not a crash.

import type { AppAccessRow } from "./types"

// Parse the JSON safely. Returns {} on null, empty string, or parse error.
function parsePermissions(
  access: AppAccessRow | null | undefined,
): Record<string, unknown> {
  if (!access || !access.permissions) return {}
  try {
    const parsed = JSON.parse(access.permissions)
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? parsed
      : {}
  } catch {
    return {}
  }
}

// Truthy-as-boolean read of a named flag. Missing key, malformed JSON,
// null/undefined access → false.
export function getPermission(
  access: AppAccessRow | null | undefined,
  flag: string,
): boolean {
  const p = parsePermissions(access)
  return p[flag] === true
}

// Convenience for writing permission flags back to a row. Returns the new
// JSON string (the caller persists it). Drops null/undefined access by
// starting from {}.
export function setPermission(
  access: AppAccessRow | null | undefined,
  flag: string,
  value: boolean,
): string {
  const p = parsePermissions(access)
  if (value) p[flag] = true
  else delete p[flag]
  return JSON.stringify(p)
}
