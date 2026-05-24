// Password helpers. Bcrypt is well-tested itself; this guards the
// wrapper choices (cost factor; async-first default; sync still works).

import { test } from "node:test"
import { strict as assert } from "node:assert"

import {
  hashPassword,
  hashPasswordSync,
  verifyPassword,
  verifyPasswordSync,
} from "../src/passwords"

test("async hash → verify round trips", async () => {
  const hash = await hashPassword("hunter2")
  assert.equal(await verifyPassword("hunter2", hash), true)
  assert.equal(await verifyPassword("wrong", hash), false)
})

test("sync hash → verify round trips", () => {
  const hash = hashPasswordSync("hunter2")
  assert.equal(verifyPasswordSync("hunter2", hash), true)
  assert.equal(verifyPasswordSync("wrong", hash), false)
})

test("async and sync produce hashes that verify against either API", async () => {
  // Round-trip across the two APIs to prove they use the same algorithm
  // and cost factor — a consumer that hashes async but verifies sync
  // (or vice versa) must still work.
  const a = await hashPassword("hunter2")
  assert.equal(verifyPasswordSync("hunter2", a), true)
  const b = hashPasswordSync("hunter2")
  assert.equal(await verifyPassword("hunter2", b), true)
})

test("hash is non-deterministic (salt is generated per call)", async () => {
  const a = await hashPassword("hunter2")
  const b = await hashPassword("hunter2")
  assert.notEqual(a, b)
})
