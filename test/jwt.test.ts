// JWT primitives: sign, verify, round-trip, expiry, tampering, missing
// iat, algorithm pinning, payload-shape enforcement.

import { test } from "node:test"
import { strict as assert } from "node:assert"

// Force a deterministic, well-formed (length-32) secret for the test
// process before requiring the lib.
process.env.JWT_SECRET = "test-secret-12345678901234567890"
process.env.NODE_ENV = "test"

import { createJWT, createServiceToken, verifyJWT } from "../src/jwt"
import { SERVICE_AUD, SERVICE_SUB_PREFIX } from "../src/types"

test("createJWT then verifyJWT round-trips the payload", () => {
  const token = createJWT({ sub: "user-1", role: "staff", name: "Joel" })
  const decoded = verifyJWT(token)
  assert.ok(decoded, "verify should succeed")
  assert.equal(decoded.sub, "user-1")
  assert.equal("aud" in decoded, false)
  // Narrow via discriminator
  if (!("aud" in decoded)) {
    assert.equal(decoded.role, "staff")
    assert.equal(decoded.name, "Joel")
  }
  assert.equal(typeof decoded.iat, "number")
})

test("createServiceToken sets aud, prefixes sub, omits role", () => {
  const t1 = createServiceToken("odin")
  const d1 = verifyJWT(t1)
  assert.ok(d1)
  assert.equal(d1.sub, `${SERVICE_SUB_PREFIX}odin`)
  assert.ok("aud" in d1 && d1.aud === SERVICE_AUD)
  assert.equal("role" in d1, false)

  // Already-prefixed name is not double-prefixed.
  const t2 = createServiceToken(`${SERVICE_SUB_PREFIX}inquiries`)
  assert.equal(verifyJWT(t2).sub, `${SERVICE_SUB_PREFIX}inquiries`)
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
  const jwt = require("jsonwebtoken")
  const noIat = jwt.sign(
    { sub: "user-1", role: "staff", name: "Joel" },
    "test-secret-12345678901234567890",
    { noTimestamp: true, algorithm: "HS256" },
  )
  assert.equal(verifyJWT(noIat), null, "no-iat token must be rejected")
})

test("verifyJWT returns null when sub is missing", () => {
  const jwt = require("jsonwebtoken")
  const noSub = jwt.sign(
    { role: "staff", name: "Joel" },
    "test-secret-12345678901234567890",
    {
      algorithm: "HS256",
    },
  )
  assert.equal(verifyJWT(noSub), null)
})

test("verifyJWT returns null on expired token", () => {
  const jwt = require("jsonwebtoken")
  // expiresIn:"-1s" mints a token already past exp at issuance.
  const expired = jwt.sign(
    { sub: "user-1", role: "staff", name: "Joel" },
    "test-secret-12345678901234567890",
    { expiresIn: "-1s", algorithm: "HS256" },
  )
  assert.equal(verifyJWT(expired), null)
})

test("verifyJWT rejects token signed with HS512 (algorithm pinning)", () => {
  // Same secret, different algorithm — must be rejected. Pre-empts an
  // attacker injecting a different alg or a future jsonwebtoken default
  // change widening the accepted set.
  const jwt = require("jsonwebtoken")
  const hs512 = jwt.sign(
    { sub: "user-1", role: "staff", name: "Joel" },
    "test-secret-12345678901234567890",
    { algorithm: "HS512" },
  )
  assert.equal(verifyJWT(hs512), null)
})

test("verifyJWT rejects a human token that also carries aud:service", () => {
  // Shape enforcement: a token with BOTH role and aud is rejected, even
  // if signed correctly. The frozen contract is one shape or the other.
  const jwt = require("jsonwebtoken")
  const mixed = jwt.sign(
    { sub: "user-1", role: "superadmin", name: "Joel", aud: SERVICE_AUD },
    "test-secret-12345678901234567890",
    { algorithm: "HS256" },
  )
  assert.equal(verifyJWT(mixed), null)
})

test("verifyJWT rejects a service token whose sub doesn't start with service-", () => {
  // The SERVICE_SUB_PREFIX invariant: service identity is encoded in
  // sub, not just aud. A token claiming aud:service with a regular sub
  // is rejected.
  const jwt = require("jsonwebtoken")
  const fake = jwt.sign({ sub: "user-1" }, "test-secret-12345678901234567890", {
    algorithm: "HS256",
    audience: SERVICE_AUD,
  })
  assert.equal(verifyJWT(fake), null)
})

test("verifyJWT rejects a token with unknown aud", () => {
  const jwt = require("jsonwebtoken")
  const wrongAud = jwt.sign(
    { sub: `${SERVICE_SUB_PREFIX}odin` },
    "test-secret-12345678901234567890",
    { algorithm: "HS256", audience: "other" },
  )
  assert.equal(verifyJWT(wrongAud), null)
})

test("verifyJWT rejects a human token with an unknown role", () => {
  const jwt = require("jsonwebtoken")
  const ghost = jwt.sign(
    { sub: "user-1", role: "manager", name: "Joel" },
    "test-secret-12345678901234567890",
    { algorithm: "HS256" },
  )
  assert.equal(verifyJWT(ghost), null)
})

test("verifyJWT rejects a human token missing the name field", () => {
  const jwt = require("jsonwebtoken")
  const noName = jwt.sign(
    { sub: "user-1", role: "staff" },
    "test-secret-12345678901234567890",
    { algorithm: "HS256" },
  )
  assert.equal(verifyJWT(noName), null)
})

// Runs fn with JWT_SECRET / NODE_ENV swapped, then restores them.
function withEnv(env: Record<string, string | undefined>, fn: () => void) {
  const saved = { JWT_SECRET: process.env.JWT_SECRET, NODE_ENV: process.env.NODE_ENV }
  const set = (k: string, v: string | undefined) => {
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  try {
    for (const [k, v] of Object.entries(env)) set(k, v)
    fn()
  } finally {
    for (const [k, v] of Object.entries(saved)) set(k, v)
  }
}

test("no JWT_SECRET: minting throws and nothing verifies (no fallback secret)", () => {
  const token = createJWT({ sub: "user-1", role: "staff", name: "Joel" })
  const jwt = require("jsonwebtoken")
  const forged = jwt.sign({ sub: "service-x" }, "dev-secret-change-me", {
    algorithm: "HS256",
    audience: SERVICE_AUD,
  })
  for (const secret of [undefined, ""]) {
    withEnv({ JWT_SECRET: secret, NODE_ENV: "production" }, () => {
      assert.throws(() => createJWT({ sub: "user-1", role: "staff", name: "Joel" }))
      assert.throws(() => createServiceToken("odin"))
      assert.equal(verifyJWT(token), null)
      assert.equal(verifyJWT(forged), null)
    })
  }
})

test("short JWT_SECRET is refused outside tests", () => {
  withEnv({ JWT_SECRET: "too-short", NODE_ENV: "production" }, () => {
    assert.throws(() => createServiceToken("odin"))
  })
  withEnv({ JWT_SECRET: "too-short", NODE_ENV: "test" }, () => {
    assert.ok(verifyJWT(createServiceToken("odin")))
  })
})
