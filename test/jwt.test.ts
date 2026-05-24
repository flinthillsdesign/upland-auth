// JWT primitives: sign, verify, round-trip, expiry, tampering, missing iat.

import { test } from "node:test"
import { strict as assert } from "node:assert"

// Force a deterministic secret for the test process before requiring the lib.
process.env.JWT_SECRET = "test-secret-12345"
process.env.NODE_ENV = "test"

import { createJWT, createServiceToken, verifyJWT } from "../src/jwt"

test("createJWT then verifyJWT round-trips the payload", () => {
  const token = createJWT({ sub: "user-1", role: "staff", name: "Joel" })
  const decoded = verifyJWT(token)
  assert.ok(decoded, "verify should succeed")
  assert.equal(decoded!.sub, "user-1")
  assert.equal(decoded!.role, "staff")
  assert.equal(decoded!.name, "Joel")
  assert.equal(typeof decoded!.iat, "number")
  assert.equal(decoded!.aud, undefined)
})

test("createServiceToken sets aud and prefixes sub when needed", () => {
  const t1 = createServiceToken("odin")
  const d1 = verifyJWT(t1)!
  assert.equal(d1.sub, "service-odin")
  assert.equal(d1.aud, "service")
  assert.equal(d1.role, undefined)

  // Already-prefixed name is not double-prefixed.
  const t2 = createServiceToken("service-inquiries")
  assert.equal(verifyJWT(t2)!.sub, "service-inquiries")
})

test("verifyJWT returns null on bad signature", () => {
  const token = createJWT({ sub: "user-1", role: "staff", name: "Joel" })
  const tampered = token.slice(0, -4) + "AAAA"
  assert.equal(verifyJWT(tampered), null)
})

test("verifyJWT returns null on malformed token", () => {
  assert.equal(verifyJWT("not.a.jwt"), null)
  assert.equal(verifyJWT(""), null)
  assert.equal(verifyJWT("garbage"), null)
})

test("verifyJWT returns null when iat is missing", () => {
  // Hand-craft a token without iat by signing directly.
  const jwt = require("jsonwebtoken")
  const noIat = jwt.sign(
    { sub: "user-1", role: "staff" },
    "test-secret-12345",
    {
      noTimestamp: true,
    },
  )
  assert.equal(verifyJWT(noIat), null, "no-iat token must be rejected")
})

test("verifyJWT returns null when sub is missing", () => {
  const jwt = require("jsonwebtoken")
  const noSub = jwt.sign({ role: "staff" }, "test-secret-12345")
  assert.equal(verifyJWT(noSub), null)
})
