// The fail-closed gate — the part of the lib that closes the security gaps
// the philosophy doc identified across the suite.

import { test } from "node:test"
import { strict as assert } from "node:assert"

process.env.JWT_SECRET = "test-secret-12345"
process.env.NODE_ENV = "test"

import { createJWT, createServiceToken, verifyJWT } from "../src/jwt"
import { checkAccess, checkSuperadmin } from "../src/gate"
import type { AppAccessRow, UserRecord } from "../src/types"

// Test-double storage: returns whatever was preloaded.
function makeStorage(users: UserRecord[], grants: AppAccessRow[]) {
  return {
    getUser: async (sub: string) => users.find((u) => u.sub === sub) || null,
    getAccess: async (sub: string, app: string) =>
      grants.find((g) => g.user_id === sub && g.app === app) || null,
  }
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
  const s = makeStorage([staff], [])
  const d = await checkAccess(null, { app: "odin", ...s })
  assert.equal(d.ok, false)
  if (!d.ok) assert.equal(d.status, 401)
})

test("checkAccess: staff with access row → ok", async () => {
  const token = createJWT({ sub: "user-staff", role: "staff", name: "Joel" })
  const auth = verifyJWT(token)
  const s = makeStorage([staff], [
    { user_id: "user-staff", app: "odin", permissions: null },
  ])
  const d = await checkAccess(auth, { app: "odin", ...s })
  assert.equal(d.ok, true)
})

test("checkAccess: staff WITHOUT access row → 403 (fail-closed)", async () => {
  const token = createJWT({ sub: "user-staff", role: "staff", name: "Joel" })
  const auth = verifyJWT(token)
  // No grant row → must be denied. This is the fix for Forge's fail-open
  // and Claire's `if (a.iat)` gap: no row means no access, no exceptions.
  const s = makeStorage([staff], [])
  const d = await checkAccess(auth, { app: "forge", ...s })
  assert.equal(d.ok, false)
  if (!d.ok) assert.equal(d.status, 403)
})

test("checkAccess: superadmin bypasses app-access check", async () => {
  const token = createJWT({
    sub: "user-admin",
    role: "superadmin",
    name: "Joel",
  })
  const auth = verifyJWT(token)
  // No grant row, but superadmin → still ok.
  const s = makeStorage([admin], [])
  const d = await checkAccess(auth, { app: "forge", ...s })
  assert.equal(d.ok, true)
})

test("checkAccess: service token rejected by default", async () => {
  const token = createServiceToken("odin")
  const auth = verifyJWT(token)
  const s = makeStorage([], [])
  const d = await checkAccess(auth, { app: "inquiries", ...s })
  assert.equal(d.ok, false)
  if (!d.ok) assert.equal(d.status, 403)
})

test("checkAccess: service token allowed when allowService=true", async () => {
  const token = createServiceToken("odin")
  const auth = verifyJWT(token)
  const s = makeStorage([], [])
  const d = await checkAccess(auth, {
    app: "inquiries",
    ...s,
    allowService: true,
  })
  assert.equal(d.ok, true)
})

test("checkAccess: honors token_invalid_before", async () => {
  // Issue token, then push token_invalid_before to "now" (future of iat).
  const token = createJWT({ sub: "user-staff", role: "staff", name: "Joel" })
  const auth = verifyJWT(token)
  const futureCutoff = new Date(Date.now() + 60_000).toISOString()
  const revokedStaff: UserRecord = {
    ...staff,
    token_invalid_before: futureCutoff,
  }
  const s = makeStorage([revokedStaff], [
    { user_id: "user-staff", app: "odin", permissions: null },
  ])
  const d = await checkAccess(auth, { app: "odin", ...s })
  assert.equal(d.ok, false)
  if (!d.ok) assert.equal(d.status, 401)
})

test("checkAccess: tolerates past token_invalid_before (older than iat)", async () => {
  const token = createJWT({ sub: "user-staff", role: "staff", name: "Joel" })
  const auth = verifyJWT(token)
  // Cutoff is way in the past — iat is after it, so token is still valid.
  const pastCutoff = new Date(Date.now() - 86_400_000).toISOString()
  const u: UserRecord = { ...staff, token_invalid_before: pastCutoff }
  const s = makeStorage([u], [
    { user_id: "user-staff", app: "odin", permissions: null },
  ])
  const d = await checkAccess(auth, { app: "odin", ...s })
  assert.equal(d.ok, true)
})

test("checkSuperadmin: staff token → 403", async () => {
  const token = createJWT({ sub: "user-staff", role: "staff", name: "Joel" })
  const auth = verifyJWT(token)
  const s = makeStorage([staff], [])
  const d = await checkSuperadmin(auth, { getUser: s.getUser })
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
  const s = makeStorage([admin], [])
  const d = await checkSuperadmin(auth, { getUser: s.getUser })
  assert.equal(d.ok, true)
})

test("checkSuperadmin: still rejects token if DB role no longer superadmin", async () => {
  // Token says superadmin but the user record was downgraded — DB wins.
  const token = createJWT({
    sub: "user-admin",
    role: "superadmin",
    name: "Joel",
  })
  const auth = verifyJWT(token)
  const downgraded: UserRecord = { ...admin, role: "staff" }
  const s = makeStorage([downgraded], [])
  const d = await checkSuperadmin(auth, { getUser: s.getUser })
  assert.equal(d.ok, false)
})
