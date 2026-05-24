// Defensive permission reads — the runtime half of Q5's schema-coordination
// answer. Missing / null / malformed → false, never crash. Also: bulk
// readPermissions and the WeakMap memoization that prevents re-parsing
// the same JSON when a route checks multiple flags.

import { test } from "node:test"
import { strict as assert } from "node:assert"

import {
  getPermission,
  readPermissions,
  setPermission,
} from "../src/permissions"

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
  // Capability flags must be literal `true` to grant — typos and partial
  // migrations shouldn't accidentally elevate.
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

test("readPermissions: returns only literal-true flags", () => {
  const map = readPermissions({
    user_id: "u",
    app: "scheduler",
    permissions: '{"finance":true,"reports":false,"audit":1,"misc":"yes"}',
  })
  assert.deepEqual(map, { finance: true })
})

test("readPermissions: null row → empty object", () => {
  assert.deepEqual(readPermissions(null), {})
})

test("getPermission: WeakMap memoization — same row, multiple reads do one parse", () => {
  // Build a row whose JSON string would throw on a second parse if we
  // somehow round-tripped it through a destructive operation. The real
  // assertion is the speed/no-rework guarantee; we approximate it by
  // patching JSON.parse for one call and proving subsequent reads of
  // the SAME row don't go through parse.
  const row = {
    user_id: "u",
    app: "scheduler",
    permissions: '{"finance":true,"reports":true}',
  }
  // Warm the cache with the first read.
  assert.equal(getPermission(row, "finance"), true)

  // Monkey-patch JSON.parse to blow up — if memoization works, the next
  // reads of the same row never call it.
  const realParse = JSON.parse
  let parseCalls = 0
  ;(JSON as any).parse = (s: string) => {
    parseCalls++
    return realParse(s)
  }
  try {
    assert.equal(getPermission(row, "finance"), true)
    assert.equal(getPermission(row, "reports"), true)
    assert.deepEqual(readPermissions(row), { finance: true, reports: true })
    assert.equal(
      parseCalls,
      0,
      "subsequent reads of the same row should not re-parse",
    )
  } finally {
    ;(JSON as any).parse = realParse
  }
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
