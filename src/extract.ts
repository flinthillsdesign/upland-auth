// Extract auth from an HTTP request's headers. Tolerates both lowercase
// and capitalized Authorization header (Netlify normalizes lower; Express
// often preserves whatever the client sent).

import { verifyJWT } from "./jwt"
import type { AuthPayload } from "./types"

// Headers map shape varies by framework. The lib accepts the loose union
// rather than tying itself to Express or Netlify's specific types.
export type Headers = Record<string, string | string[] | undefined>

function pickHeader(headers: Headers, name: string): string | null {
  const lower = name.toLowerCase()
  for (const k of Object.keys(headers)) {
    if (k.toLowerCase() === lower) {
      const v = headers[k]
      if (typeof v === "string") return v
      if (Array.isArray(v) && v.length > 0) return v[0]!
    }
  }
  return null
}

// Returns the verified AuthPayload, or null if the header is missing,
// malformed, or the token fails verification. Never throws.
export function getAuth(headers: Headers): AuthPayload | null {
  const header = pickHeader(headers, "authorization")
  if (!header || !header.startsWith("Bearer ")) return null
  return verifyJWT(header.slice(7))
}
