"""Password hashing with scrypt from the standard library, one random salt per password.

Stored form: ``scrypt$<n>$<r>$<p>$<salt hex>$<hash hex>``. The parameters travel with each
hash, so they can be raised later; a hash with older parameters still verifies, and the
caller replaces it at the next sign-in (needs_rehash).

Parameters, and where they come from:
- N=2**14, r=8, p=5: one of the equivalent scrypt settings in the OWASP Password Storage
  Cheat Sheet ("N=2^14 (16 MiB), r=8 (1024 bytes), p=5"),
  https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- Memory: 128 * r * N = 16 MiB, inside the limit the Python docs give for maxmem
  ("OpenSSL 1.1.0 defaults to 32 MiB"); the salt is 16 bytes, as the docs advise ("about
  16 or more bytes from a proper source"),
  https://docs.python.org/3/library/hashlib.html#hashlib.scrypt

Any other stored value, the unsalted MD5 hashes from before this fix included, is not
usable: no password verifies against it, and the account signs in again only after a
password reset. Those hashes leaked with the database, so they are already the attacker's.
"""

import hashlib
import hmac
import secrets

N = 2**14  # CPU and memory cost: 128 * r * n bytes, 16 MiB here
R = 8
P = 5
SALT_BYTES = 16
KEY_BYTES = 64
SCHEME = "scrypt"
FIELDS = 6
# Stored in place of a hash that must never verify again. Not hex, so no hash equals it.
INVALIDATED = "!"


def _derive(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode(), salt=salt, n=n, r=r, p=p, maxmem=256 * r * n, dklen=KEY_BYTES
    )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(SALT_BYTES)
    key = _derive(password, salt, N, R, P)
    return f"{SCHEME}${N}${R}${P}${salt.hex()}${key.hex()}"


def is_usable(stored: str) -> bool:
    """True for a scrypt hash in the stored form; False for anything else (legacy or
    invalidated), which no password may verify against."""
    parts = stored.split("$")
    return len(parts) == FIELDS and parts[0] == SCHEME


def verify_password(password: str, stored: str) -> bool:
    if not is_usable(stored):
        raise ValueError("unknown password hash format")
    parts = stored.split("$")
    n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
    key = _derive(password, bytes.fromhex(parts[4]), n, r, p)
    return hmac.compare_digest(key, bytes.fromhex(parts[5]))


def needs_rehash(stored: str) -> bool:
    """True for a usable hash made with other parameters than the current ones."""
    return not stored.startswith(f"{SCHEME}${N}${R}${P}$")


# Verified against when the username does not exist, so a miss costs as long as a hit.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
