// Role helpers and the hasRole compatibility shim. Type predicates narrow
// the AuthPayload union, so the test asserts both runtime behavior and
// that narrowing reaches the typed-field reads.

import { test } from "node:test"
import { strict as assert } from "node:assert"

import { hasRole, isService, isStaff, isSuperadmin, isTeam } from "../src/roles"
import type { HumanPayload, ServicePayload } from "../src/types"
import { SERVICE_AUD } from "../src/types"

const admin: HumanPayload = { sub: "u1", role: "superadmin", name: "A", iat: 1 }
const staff: HumanPayload = { sub: "u2", role: "staff", name: "S", iat: 1 }
const service: ServicePayload = {
  sub: "service-odin",
  aud: SERVICE_AUD,
  iat: 1,
}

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

test("isService (type predicate)", () => {
  assert.equal(isService(service), true)
  assert.equal(isService(staff), false)
  assert.equal(isService(admin), false)
  assert.equal(isService(null), false)
})

test("isTeam: covers both human tiers, excludes services", () => {
  assert.equal(isTeam(admin), true)
  assert.equal(isTeam(staff), true)
  assert.equal(isTeam(service), false)
  assert.equal(isTeam(null), false)
})

test("hasRole: shim matches the old auth.ts signature", () => {
  // Exact-match
  assert.equal(hasRole(admin, "superadmin"), true)
  assert.equal(hasRole(staff, "superadmin"), false)
  // Multi-arg (the common "superadmin or staff" pattern)
  assert.equal(hasRole(staff, "superadmin", "staff"), true)
  assert.equal(hasRole(admin, "superadmin", "staff"), true)
  // Service tokens never match a role check
  assert.equal(hasRole(service, "superadmin", "staff"), false)
  // Nullish
  assert.equal(hasRole(null, "superadmin"), false)
  assert.equal(hasRole(undefined, "superadmin"), false)
  // Empty roles list
  assert.equal(hasRole(admin), false)
})
