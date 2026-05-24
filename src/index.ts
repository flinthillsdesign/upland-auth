// @upland/auth — shared auth library for the Upland Workshop app suite.
//
// One frozen JWT contract: {sub, role, name} for humans, {sub, aud: "service"}
// for services. Fail-closed app-access gate. Defensive permission reads.
// Storage-agnostic — apps provide getUser/getAccess callbacks.
//
// See the auth philosophy doc in upland-odin for the model this encodes.

export { createJWT, createServiceToken, verifyJWT } from "./jwt"
export { getAuth } from "./extract"
export type { Headers } from "./extract"
export { isSuperadmin, isStaff, isService, isHuman } from "./roles"
export { getPermission, setPermission } from "./permissions"
export { checkAccess, checkSuperadmin } from "./gate"
export type { CheckOptions, Decision } from "./gate"
export { hashPassword, verifyPassword } from "./passwords"
export type {
  AuthPayload,
  Role,
  UserRecord,
  AppAccessRow,
  GetUser,
  GetAccess,
} from "./types"
