"""Password hashing.

Stored form: the hex MD5 digest of the password.
"""

import hashlib
import hmac
import secrets


def hash_password(password: str) -> str:
    # VULNERABLE (a04-password-hashing): unsalted, fast MD5. Do not copy.
    return hashlib.md5(password.encode()).hexdigest()


def verify_password(password: str, stored: str) -> bool:
    return hmac.compare_digest(hash_password(password), stored)


# Verified against when the username does not exist, so a miss costs as long as a hit.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
