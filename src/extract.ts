// Extract auth from an HTTP request's headers.
//
// Hot path: direct lowercase lookup first (Netlify and Express both
// lower-case incoming header names off the wire), with a case-insensitive
// fallback for any framework that doesn't. Avoids the per-request
// `Object.keys().map(toLowerCase)` scan on the 99% case.

import { verifyJWT } from "./jwt"
import type { AuthPayload, HttpHeaders } from "./types"

function pickHeader(headers: HttpHeaders, name: string): string | null {
  const lower = name.toLowerCase()
  // Direct hit covers Netlify (always lowercased) and Node's HTTP parser
  // (which lower-cases incoming names too). 99%+ of requests land here.
  const direct = headers[lower]
  if (direct !== undefined) {
    if (typeof direct === "string") return direct
    if (Array.isArray(direct) && direct.length > 0) return direct[0] ?? null
  }
  // Fallback: case-insensitive walk for any framework that preserves
  // wire casing differently.
  for (const k in headers) {
    if (k.toLowerCase() === lower) {
      const v = headers[k]
      if (typeof v === "string") return v
      if (Array.isArray(v) && v.length > 0) return v[0] ?? null
    }
  }
  return null
}

// RFC 6750 says the scheme is "Bearer" (capital B), but real-world
// clients sometimes send "bearer ". Accept either to avoid silent 401s
// during the cutover when consumer apps change framework or middleware.
const BEARER_RE = /^Bearer\s+/i

// Returns the verified AuthPayload, or null if the header is missing,
// malformed, or the token fails verification. Never throws.
export function getAuth(headers: HttpHeaders): AuthPayload | null {
  const header = pickHeader(headers, "authorization")
  if (!header) return null
  const match = header.match(BEARER_RE)
  if (!match) return null
  const token = header.slice(match[0].length).trim()
  if (!token) return null
  return verifyJWT(token)
}
