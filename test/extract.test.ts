// Extract auth from HTTP headers. Hot-path entry — every authenticated
// request lands here first — so the case-insensitivity, bearer-scheme
// tolerance, and array-valued header handling all need explicit coverage.

import { test } from "node:test"
import { strict as assert } from "node:assert"

process.env.JWT_SECRET = "test-secret-12345678901234567890"
process.env.NODE_ENV = "test"

import { getAuth } from "../src/extract"
import { createJWT } from "../src/jwt"

function makeToken() {
  return createJWT({ sub: "user-1", role: "staff", name: "Joel" })
}

test("getAuth: lowercase `authorization` header (Netlify shape) works", () => {
  const auth = getAuth({ authorization: `Bearer ${makeToken()}` })
  assert.ok(auth)
  assert.equal(auth.sub, "user-1")
})

test("getAuth: mixed-case `Authorization` header (Express shape) works", () => {
  const auth = getAuth({ Authorization: `Bearer ${makeToken()}` })
  assert.ok(auth)
})

test("getAuth: SCREAMING-CASE header still works via fallback scan", () => {
  const auth = getAuth({ AUTHORIZATION: `Bearer ${makeToken()}` })
  assert.ok(auth)
})

test("getAuth: lowercase `bearer` scheme is accepted", () => {
  // Some clients/proxies lowercase the scheme. We tolerate it to avoid
  // silent 401s during framework swaps; the canonical scheme is "Bearer".
  const auth = getAuth({ authorization: `bearer ${makeToken()}` })
  assert.ok(auth)
})

test("getAuth: missing header → null", () => {
  assert.equal(getAuth({}), null)
})

test("getAuth: non-Bearer scheme → null", () => {
  assert.equal(getAuth({ authorization: "Basic dXNlcjpwYXNz" }), null)
})

test("getAuth: Bearer with empty token → null", () => {
  assert.equal(getAuth({ authorization: "Bearer " }), null)
  assert.equal(getAuth({ authorization: "Bearer    " }), null)
})

test("getAuth: array-valued header (older Express / proxies) uses first value", () => {
  const t = makeToken()
  const auth = getAuth({ authorization: [`Bearer ${t}`, `Bearer junk`] })
  assert.ok(auth)
})

test("getAuth: undefined header value → null", () => {
  assert.equal(getAuth({ authorization: undefined }), null)
})

test("getAuth: bad token → null (no throw)", () => {
  assert.equal(getAuth({ authorization: "Bearer not.a.real.jwt" }), null)
})

test("getAuth: composes cleanly through getAuth → verified payload", () => {
  // End-to-end smoke: a Netlify-shaped request ends with a usable auth.
  // This is the worked example consumers will copy.
  const headers = { authorization: `Bearer ${makeToken()}` }
  const auth = getAuth(headers)
  assert.ok(auth)
  if (!("aud" in auth)) {
    assert.equal(auth.role, "staff")
    assert.equal(auth.name, "Joel")
  }
})
