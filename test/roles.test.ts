// Role helpers. Trivial but every consumer relies on the semantics.

import { test } from "node:test"
import { strict as assert } from "node:assert"

import { isHuman, isService, isStaff, isSuperadmin } from "../src/roles"

const admin = { sub: "u1", role: "superadmin" as const, iat: 1 }
const staff = { sub: "u2", role: "staff" as const, iat: 1 }
const service = { sub: "service-odin", aud: "service" as const, iat: 1 }

test("isSuperadmin", () => {
  assert.equal(isSuperadmin(admin), true)
  assert.equal(isSuperadmin(staff), false)
  assert.equal(isSuperadmin(service), false)
  assert.equal(isSuperadmin(null), false)
  assert.equal(isSuperadmin(undefined), false)
})

test("isStaff: superadmins are NOT staff (separate tier)", () => {
  assert.equal(isStaff(staff), true)
  assert.equal(isStaff(admin), false)
  assert.equal(isStaff(service), false)
  assert.equal(isStaff(null), false)
})

test("isService", () => {
  assert.equal(isService(service), true)
  assert.equal(isService(staff), false)
  assert.equal(isService(admin), false)
  assert.equal(isService(null), false)
})

test("isHuman covers both human tiers", () => {
  assert.equal(isHuman(admin), true)
  assert.equal(isHuman(staff), true)
  assert.equal(isHuman(service), false)
  assert.equal(isHuman(null), false)
})
