// @upland/auth — shared auth library for the Upland Workshop app suite.
//
// One frozen JWT contract: {sub, role, name} for humans,
// {sub, aud: "service"} for services. Shape enforced at the verify
// boundary, not by every gate. Fail-closed app-access gate. Defensive
// permission reads. Storage-agnostic — apps implement AuthStorage.
//
// See the auth philosophy doc in upland-odin for the model this encodes.

export { createJWT, createServiceToken, verifyJWT } from "./jwt"
export { getAuth } from "./extract"
export { isSuperadmin, isStaff, isService, isTeam, hasRole } from "./roles"
export { getPermission, readPermissions, setPermission } from "./permissions"
export { checkAccess, checkSuperadmin } from "./gate"
export {
  hashPassword,
  hashPasswordSync,
  verifyPassword,
  verifyPasswordSync,
} from "./passwords"
export type {
  CheckOptions,
  Decision,
  DecisionOk,
  DecisionFail,
  SuperadminOptions,
} from "./gate"
export { SERVICE_AUD, SERVICE_SUB_PREFIX } from "./types"
export type {
  AppAccessRow,
  AuthPayload,
  AuthStorage,
  HttpHeaders,
  HumanPayload,
  Role,
  ServicePayload,
  UserRecord,
} from "./types"
