// Password hashing. Thin wrappers over bcryptjs. Both sync and async
// variants are exported; async is the default for any new code so a
// long-lived process serving multiple concurrent logins doesn't fully
// block its event loop on one bcrypt invocation. Sync remains for
// callers that genuinely need it (single-shot CLI scripts, tests).

import bcrypt from "bcryptjs"

const BCRYPT_ROUNDS = 10

export function hashPassword(plain: string): Promise<string> {
  return bcrypt.hash(plain, BCRYPT_ROUNDS)
}

export function verifyPassword(plain: string, hash: string): Promise<boolean> {
  return bcrypt.compare(plain, hash)
}

export function hashPasswordSync(plain: string): string {
  return bcrypt.hashSync(plain, BCRYPT_ROUNDS)
}

export function verifyPasswordSync(plain: string, hash: string): boolean {
  return bcrypt.compareSync(plain, hash)
}
