// Password hashing. Thin wrapper over bcryptjs to keep one source of
// truth for the cost factor across the suite (previously copied 9x with
// inconsistent rounds).

import bcrypt from "bcryptjs"

const BCRYPT_ROUNDS = 10

export function hashPassword(plain: string): string {
  return bcrypt.hashSync(plain, BCRYPT_ROUNDS)
}

export function verifyPassword(plain: string, hash: string): boolean {
  return bcrypt.compareSync(plain, hash)
}
