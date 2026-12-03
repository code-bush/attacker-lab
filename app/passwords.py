"""Password hashing with scrypt from the standard library, one random salt per password.

Stored form: ``scrypt$<n>$<r>$<p>$<salt hex>$<hash hex>``. The parameters travel with each
hash, so they can be raised later and old hashes still verify.
"""

import hashlib
import hmac
import secrets

N = 2**14  # CPU and memory cost: 128 * r * n bytes, 16 MiB here
R = 8
P = 1
SALT_BYTES = 16
KEY_BYTES = 64
SCHEME = "scrypt"
FIELDS = 6


def _derive(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode(), salt=salt, n=n, r=r, p=p, maxmem=256 * r * n, dklen=KEY_BYTES
    )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(SALT_BYTES)
    key = _derive(password, salt, N, R, P)
    return f"{SCHEME}${N}${R}${P}${salt.hex()}${key.hex()}"


def verify_password(password: str, stored: str) -> bool:
    parts = stored.split("$")
    if len(parts) != FIELDS or parts[0] != SCHEME:
        raise ValueError("unknown password hash format")
    n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
    key = _derive(password, bytes.fromhex(parts[4]), n, r, p)
    return hmac.compare_digest(key, bytes.fromhex(parts[5]))


# Verified against when the username does not exist, so a miss costs as long as a hit.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
