// Defensive permission reads. The `permissions` column on user_app_access
// is TEXT (JSON) and nullable; a flag may be absent in the JSON; the JSON
// itself may be malformed if hand-edited. Every accessor returns a safe
// default (false / absent) on any of those conditions.
//
// This is the runtime half of the Q5 schema-coordination answer (see
// philosophy doc): a dependent app that picks up a new lib version
// expecting a flag the live schema/data doesn't have yet gets `false`,
// not a crash.

import type { AppAccessRow } from "./types"

// A frozen empty object so the "no permissions" path returns the same
// reference every time — readPermissions/getPermission do not mutate.
const EMPTY: Readonly<Record<string, unknown>> = Object.freeze({})

// Memoize the parse keyed on the row object. A route checking three
// flags (`finance`, `reports`, `audit`) would otherwise parse the same
// JSON string three times. WeakMap keys are object identity, so when the
// row is GC'd the cache entry goes with it — no manual cleanup.
//
// Caveat: if a caller mutates `access.permissions` after first read, the
// cache is stale. Access rows are conventionally treated as immutable
// snapshots from storage, so this is a non-issue in practice.
const parseCache = new WeakMap<AppAccessRow, Record<string, unknown>>()

function parsePermissions(
  access: AppAccessRow | null | undefined,
): Record<string, unknown> {
  if (!access || !access.permissions) return EMPTY
  const cached = parseCache.get(access)
  if (cached) return cached
  let result: Record<string, unknown> = EMPTY
  try {
    const parsed = JSON.parse(access.permissions)
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      result = parsed
    }
  } catch {
    // Malformed JSON → EMPTY. We don't log here; that's the consumer's
    // concern via their own observability stack.
  }
  parseCache.set(access, result)
  return result
}

// Strict-true check of a named flag. Missing key, malformed JSON,
// null/undefined access → false. Non-boolean truthy values (1, "yes",
// {}) also return false: capability flags must be literal `true` to
// grant — a typo or partial migration shouldn't accidentally elevate.
export function getPermission(
  access: AppAccessRow | null | undefined,
  flag: string,
): boolean {
  return parsePermissions(access)[flag] === true
}

// Bulk read returning every literal-true flag. Use when a route checks
// 2+ flags — saves the repeated lookup and gives a destructure-friendly
// shape: `const { finance, reports } = readPermissions(access)`.
export function readPermissions(
  access: AppAccessRow | null | undefined,
): Record<string, boolean> {
  const parsed = parsePermissions(access)
  const out: Record<string, boolean> = {}
  for (const k in parsed) {
    if (parsed[k] === true) out[k] = true
  }
  return out
}

// Returns the new JSON string for the row (the caller persists it).
// Drops null/undefined access by starting from {}.
export function setPermission(
  access: AppAccessRow | null | undefined,
  flag: string,
  value: boolean,
): string {
  // Don't memoize here — we're producing a new value for storage; the
  // cache key would either go stale or have to be invalidated.
  const base: Record<string, unknown> =
    access && access.permissions
      ? (() => {
          try {
            const p = JSON.parse(access.permissions)
            return p && typeof p === "object" && !Array.isArray(p) ? p : {}
          } catch {
            return {}
          }
        })()
      : {}
  if (value) base[flag] = true
  else delete base[flag]
  return JSON.stringify(base)
}
