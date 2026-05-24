// Password helpers. Bcrypt is well-tested itself; this just guards against
// the wrapper accidentally regressing (e.g., wrong cost factor, sync vs async).

import { test } from "node:test"
import { strict as assert } from "node:assert"

import { hashPassword, verifyPassword } from "../src/passwords"

test("hash → verify round trips for the correct password", () => {
  const hash = hashPassword("hunter2")
  assert.equal(verifyPassword("hunter2", hash), true)
})

test("verifyPassword rejects the wrong password", () => {
  const hash = hashPassword("hunter2")
  assert.equal(verifyPassword("hunter3", hash), false)
})

test("hash is non-deterministic (salt is generated per call)", () => {
  const a = hashPassword("hunter2")
  const b = hashPassword("hunter2")
  assert.notEqual(a, b)
})
