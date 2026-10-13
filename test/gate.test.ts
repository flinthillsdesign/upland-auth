// The fail-closed gate — the part of the lib that closes the security
// gaps the philosophy doc identified across the suite.

import { test } from "node:test"
import { strict as assert } from "node:assert"

process.env.JWT_SECRET = "test-secret-12345678901234567890"
process.env.NODE_ENV = "test"

import { createJWT, createServiceToken, verifyJWT } from "../src/jwt"
import { checkAccess, checkSuperadmin } from "../src/gate"
import type { AppAccessRow, AuthStorage, UserRecord } from "../src/types"

// Test-double storage. Tracks call counts so we can assert parallelism
// where it matters.
function makeStorage(
  users: UserRecord[],
  grants: AppAccessRow[],
): AuthStorage & {
  userCalls: number
  accessCalls: number
} {
  const wrapper = {
    userCalls: 0,
    accessCalls: 0,
    async getUser(sub: string) {
      wrapper.userCalls++
      return users.find((u) => u.sub === sub) || null
    },
    async getAccess(sub: string, app: string) {
      wrapper.accessCalls++
      return grants.find((g) => g.user_id === sub && g.app === app) || null
    },
  }
  return wrapper
}

const staff: UserRecord = {
  sub: "user-staff",
  role: "staff",
  token_invalid_before: null,
}
const admin: UserRecord = {
  sub: "user-admin",
  role: "superadmin",
  token_invalid_before: null,
}

test("checkAccess: missing token → 401", async () => {
  const storage = makeStorage([staff], [])
  const d = await checkAccess(null, { app: "odin", storage })
  assert.equal(d.ok, false)
  if (!d.ok) assert.equal(d.status, 401)
})

test("checkAccess: staff with access row → ok", async () => {
  const token = createJWT({ sub: "user-staff", role: "staff", name: "Joel" })
  const auth = verifyJWT(token)
  const storage = makeStorage([staff], [
    { user_id: "user-staff", app: "odin", permissions: null },
  ])
  const d = await checkAccess(auth, { app: "odin", storage })
  assert.equal(d.ok, true)
})

test("checkAccess: staff WITHOUT access row → 403 (fail-closed)", async () => {
  const token = createJWT({ sub: "user-staff", role: "staff", name: "Joel" })
  const auth = verifyJWT(token)
  const storage = makeStorage([staff], [])
  const d = await checkAccess(auth, { app: "forge", storage })
  assert.equal(d.ok, false)
  if (!d.ok) {
    assert.equal(d.status, 403)
    // App slug must NOT be in the reason — would enumerate which apps
    // the principal lacks access to.
    assert.ok(
      !d.reason.includes("forge"),
      `403 reason "${d.reason}" leaks the app slug — should be generic`,
    )
  }
})

test("checkAccess: superadmin bypasses app-access check", async () => {
  const token = createJWT({
    sub: "user-admin",
    role: "superadmin",
    name: "Joel",
  })
  const auth = verifyJWT(token)
  const storage = makeStorage([admin], [])
  const d = await checkAccess(auth, { app: "forge", storage })
  assert.equal(d.ok, true)
})

test("checkAccess: service token rejected by default", async () => {
  const token = createServiceToken("odin")
  const auth = verifyJWT(token)
  const storage = makeStorage([], [])
  const d = await checkAccess(auth, { app: "inquiries", storage })
  assert.equal(d.ok, false)
  if (!d.ok) assert.equal(d.status, 403)
})

test("checkAccess: service token allowed when allowService=true", async () => {
  const token = createServiceToken("odin")
  const auth = verifyJWT(token)
  const storage = makeStorage([], [])
  const d = await checkAccess(auth, {
    app: "inquiries",
    storage,
    allowService: true,
  })
  assert.equal(d.ok, true)
  // Service tokens skip both getUser and getAccess (no user record exists).
  assert.equal(storage.userCalls, 0)
  assert.equal(storage.accessCalls, 0)
})

test("checkAccess: honors token_invalid_before for staff", async () => {
  const token = createJWT({ sub: "user-staff", role: "staff", name: "Joel" })
  const auth = verifyJWT(token)
  const futureCutoff = new Date(Date.now() + 60_000).toISOString()
  const revokedStaff: UserRecord = {
    ...staff,
    token_invalid_before: futureCutoff,
  }
  const storage = makeStorage([revokedStaff], [
    { user_id: "user-staff", app: "odin", permissions: null },
  ])
  const d = await checkAccess(auth, { app: "odin", storage })
  assert.equal(d.ok, false)
  if (!d.ok) assert.equal(d.status, 401)
})

test("checkAccess: honors token_invalid_before for superadmin", async () => {
  // Superadmin bypasses app-access but NOT revocation. This was an
  // explicit gap pre-review (the code path through checkAccess was
  // untested for superadmin + revocation).
  const token = createJWT({
    sub: "user-admin",
    role: "superadmin",
    name: "Joel",
  })
  const auth = verifyJWT(token)
  const futureCutoff = new Date(Date.now() + 60_000).toISOString()
  const revokedAdmin: UserRecord = {
    ...admin,
    token_invalid_before: futureCutoff,
  }
  const storage = makeStorage([revokedAdmin], [])
  const d = await checkAccess(auth, { app: "forge", storage })
  assert.equal(d.ok, false)
  if (!d.ok) assert.equal(d.status, 401)
})

test("checkAccess: fail-closed on malformed token_invalid_before (NaN cutoff)", async () => {
  // Bad data shouldn't admit. Previously the Number.isFinite branch fell
  // through and the gate let the token in.
  const token = createJWT({ sub: "user-staff", role: "staff", name: "Joel" })
  const auth = verifyJWT(token)
  const badStaff: UserRecord = { ...staff, token_invalid_before: "not-a-date" }
  const storage = makeStorage([badStaff], [
    { user_id: "user-staff", app: "odin", permissions: null },
  ])
  const d = await checkAccess(auth, { app: "odin", storage })
  assert.equal(d.ok, false, "malformed cutoff must fail closed")
  if (!d.ok) assert.equal(d.status, 401)
})

test("checkAccess: token minted earlier in the same second as revocation is revoked", async () => {
  // iat is whole seconds; the cutoff is milliseconds. A token minted at
  // T.100 and a revocation at T.900 share the second T — the token must
  // not survive (the cutoff rounds up).
  const auth = verifyJWT(
    createJWT({ sub: "user-staff", role: "staff", name: "Joel" }),
  )
  assert.ok(auth)
  const sameSecond = new Date(auth.iat * 1000 + 900).toISOString()
  const u: UserRecord = { ...staff, token_invalid_before: sameSecond }
  const storage = makeStorage([u], [
    { user_id: "user-staff", app: "odin", permissions: null },
  ])
  const d = await checkAccess(auth, { app: "odin", storage })
  assert.equal(d.ok, false)
  if (!d.ok) assert.equal(d.status, 401)
})

test("checkAccess: tolerates past token_invalid_before (older than iat)", async () => {
  const token = createJWT({ sub: "user-staff", role: "staff", name: "Joel" })
  const auth = verifyJWT(token)
  const pastCutoff = new Date(Date.now() - 86_400_000).toISOString()
  const u: UserRecord = { ...staff, token_invalid_before: pastCutoff }
  const storage = makeStorage([u], [
    { user_id: "user-staff", app: "odin", permissions: null },
  ])
  const d = await checkAccess(auth, { app: "odin", storage })
  assert.equal(d.ok, true)
})

test("checkAccess: parallelizes getUser and getAccess for staff", async () => {
  // Regression guard for the Promise.all optimization. We can't measure
  // wall time deterministically, but we can assert both are called even
  // when getUser ultimately fails — proving they ran in parallel rather
  // than short-circuiting sequentially.
  const token = createJWT({ sub: "user-ghost", role: "staff", name: "Ghost" })
  const auth = verifyJWT(token)
  // No user record → getUser returns null → revocationCheck fails. But
  // getAccess is launched in parallel, so its count should still be 1.
  const storage = makeStorage([], [])
  const d = await checkAccess(auth, { app: "odin", storage })
  assert.equal(d.ok, false)
  assert.equal(storage.userCalls, 1)
  assert.equal(
    storage.accessCalls,
    1,
    "getAccess must have been called in parallel with getUser",
  )
})

test("checkSuperadmin: staff token → 403", async () => {
  const token = createJWT({ sub: "user-staff", role: "staff", name: "Joel" })
  const auth = verifyJWT(token)
  const storage = makeStorage([staff], [])
  const d = await checkSuperadmin(auth, { storage })
  assert.equal(d.ok, false)
  if (!d.ok) assert.equal(d.status, 403)
})

test("checkSuperadmin: superadmin token → ok", async () => {
  const token = createJWT({
    sub: "user-admin",
    role: "superadmin",
    name: "Joel",
  })
  const auth = verifyJWT(token)
  const storage = makeStorage([admin], [])
  const d = await checkSuperadmin(auth, { storage })
  assert.equal(d.ok, true)
})

test("checkSuperadmin: rejects token if DB role no longer superadmin", async () => {
  // Token says superadmin but the DB record was downgraded — DB wins.
  const token = createJWT({
    sub: "user-admin",
    role: "superadmin",
    name: "Joel",
  })
  const auth = verifyJWT(token)
  const downgraded: UserRecord = { ...admin, role: "staff" }
  const storage = makeStorage([downgraded], [])
  const d = await checkSuperadmin(auth, { storage })
  assert.equal(d.ok, false)
})

test("checkSuperadmin: honors token_invalid_before", async () => {
  const token = createJWT({
    sub: "user-admin",
    role: "superadmin",
    name: "Joel",
  })
  const auth = verifyJWT(token)
  const futureCutoff = new Date(Date.now() + 60_000).toISOString()
  const revokedAdmin: UserRecord = {
    ...admin,
    token_invalid_before: futureCutoff,
  }
  const storage = makeStorage([revokedAdmin], [])
  const d = await checkSuperadmin(auth, { storage })
  assert.equal(d.ok, false)
  if (!d.ok) assert.equal(d.status, 401)
})

test("checkSuperadmin: service token rejected by default", async () => {
  const token = createServiceToken("odin")
  const auth = verifyJWT(token)
  const storage = makeStorage([], [])
  const d = await checkSuperadmin(auth, { storage })
  assert.equal(d.ok, false)
  if (!d.ok) assert.equal(d.status, 403)
})
