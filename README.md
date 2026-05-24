# @upland/auth

Shared auth library for the Upland Workshop app suite. Replaces nine copies of
`lib/auth.ts` that had drifted across the suite into security gaps.

See [`upland-odin/upland-auth-philosophy.md`](https://github.com/flinthillsdesign/upland-odin/blob/main/upland-auth-philosophy.md)
for the model this encodes.

## Install

In a consumer app's `package.json`:

```json
"dependencies": {
  "@upland/auth": "github:flinthillsdesign/upland-auth#v0.1.0"
}
```

Pin to a tag (`#v0.1.0`) so updates are deliberate.

## What it gives you

- **One frozen JWT contract** — `{sub, role, name}` for humans,
  `{sub, aud: "service"}` for service tokens
- **Fail-closed app-access gate** — no `user_app_access` row → 403, no exceptions
- **Defensive permission reads** — missing column / null JSON / missing key → `false`
- **Live revocation honored** — every check honors `token_invalid_before`
- **Storage-agnostic** — apps pass in `getUser`/`getAccess` callbacks; the lib
  never touches the DB itself

## Quick example

```ts
import { getAuth, checkAccess } from "@upland/auth";

const auth = getAuth(event.headers);
const decision = await checkAccess(auth, {
  app: "scheduler",
  getUser: async (sub) => authStorage.getUser(sub),
  getAccess: async (sub, app) => authStorage.getAppAccess(sub, app),
});

if (!decision.ok) {
  return json(decision.status, { error: decision.reason });
}
// decision.auth is the verified AuthPayload
```

Routes that need to accept cross-app service calls:

```ts
const decision = await checkAccess(auth, {
  app: "inquiries",
  getUser, getAccess,
  allowService: true,  // accept aud:"service" tokens too
});
```

Superadmin-only routes:

```ts
import { checkSuperadmin } from "@upland/auth";
const decision = await checkSuperadmin(auth, { getUser });
```

## API

| Export | Purpose |
|---|---|
| `createJWT({sub, role, name})` | Mint a human JWT (7d expiry) |
| `createServiceToken(callerName)` | Mint a service JWT (5m expiry, `aud:"service"`) |
| `verifyJWT(token)` | Verify; returns `AuthPayload | null`; enforces `iat` |
| `getAuth(headers)` | Extract + verify Bearer token; tolerates header casing |
| `isSuperadmin(auth)`, `isStaff`, `isService`, `isHuman` | Role helpers |
| `getPermission(access, flag)` | Defensive permission read (missing → `false`) |
| `setPermission(access, flag, value)` | Returns new JSON for the row |
| `checkAccess(auth, opts)` | Fail-closed composite gate |
| `checkSuperadmin(auth, opts)` | Superadmin-only gate |
| `hashPassword`, `verifyPassword` | bcrypt wrappers (rounds=10) |

## Required env vars

- `JWT_SECRET` — shared across all consumer apps. Rotate-rarely-and-redeploy
  (see the runbook in the philosophy doc).

## Develop

```bash
npm install
npm test       # type-check + node --test
npm run build  # tsc → dist/
npm run lint
```

## License

Internal — All Rights Reserved.
