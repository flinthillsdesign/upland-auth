// Defensive permission reads — the second half of Q5's schema-coordination
// answer. Missing / null / malformed → false, never crash.

import { test } from "node:test"
import { strict as assert } from "node:assert"

import { getPermission, setPermission } from "../src/permissions"

test("getPermission: null access row → false", () => {
  assert.equal(getPermission(null, "finance"), false)
  assert.equal(getPermission(undefined, "finance"), false)
})

test("getPermission: null permissions JSON → false", () => {
  assert.equal(
    getPermission(
      { user_id: "u", app: "scheduler", permissions: null },
      "finance",
    ),
    false,
  )
})

test("getPermission: missing flag → false", () => {
  assert.equal(
    getPermission(
      { user_id: "u", app: "scheduler", permissions: "{}" },
      "finance",
    ),
    false,
  )
})

test("getPermission: malformed JSON → false (no crash)", () => {
  assert.equal(
    getPermission(
      { user_id: "u", app: "scheduler", permissions: "not json" },
      "finance",
    ),
    false,
  )
})

test("getPermission: present flag → true", () => {
  assert.equal(
    getPermission(
      { user_id: "u", app: "scheduler", permissions: '{"finance":true}' },
      "finance",
    ),
    true,
  )
})

test("getPermission: truthy-but-not-strictly-true → false (strict)", () => {
  // Be strict: only literal `true` counts. Strings/numbers shouldn't accidentally grant.
  assert.equal(
    getPermission(
      { user_id: "u", app: "scheduler", permissions: '{"finance":1}' },
      "finance",
    ),
    false,
  )
  assert.equal(
    getPermission(
      { user_id: "u", app: "scheduler", permissions: '{"finance":"yes"}' },
      "finance",
    ),
    false,
  )
})

test("setPermission: adds flag and returns new JSON", () => {
  const next = setPermission(
    { user_id: "u", app: "scheduler", permissions: null },
    "finance",
    true,
  )
  assert.equal(JSON.parse(next).finance, true)
})

test("setPermission: removes flag when value=false", () => {
  const next = setPermission(
    {
      user_id: "u",
      app: "scheduler",
      permissions: '{"finance":true,"other":true}',
    },
    "finance",
    false,
  )
  const parsed = JSON.parse(next)
  assert.equal(parsed.finance, undefined)
  assert.equal(parsed.other, true)
})
