from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


class PasswordHasher:
    def __init__(
        self,
        *,
        n: int = SCRYPT_N,
        r: int = SCRYPT_R,
        p: int = SCRYPT_P,
        dklen: int = SCRYPT_DKLEN,
        salt_bytes: int = 16,
    ) -> None:
        self.n = n
        self.r = r
        self.p = p
        self.dklen = dklen
        self.salt_bytes = salt_bytes

    def hash(self, password: str) -> str:
        if not password or len(password) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        salt = secrets.token_bytes(self.salt_bytes)
        derived_key = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=self.n,
            r=self.r,
            p=self.p,
            dklen=self.dklen,
        )
        salt_base64 = base64.b64encode(salt).decode("ascii")
        derived_key_base64 = base64.b64encode(derived_key).decode("ascii")
        return f"scrypt${self.n}${self.r}${self.p}${salt_base64}${derived_key_base64}"

    def verify(self, password: str, stored_hash: str) -> bool:
        if not password or not stored_hash:
            return False
        parts = stored_hash.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        try:
            cost_factor, block_size, parallelization = int(parts[1]), int(parts[2]), int(parts[3])
            salt = base64.b64decode(parts[4].encode("ascii"))
            expected = base64.b64decode(parts[5].encode("ascii"))
        except Exception:
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=cost_factor,
            r=block_size,
            p=parallelization,
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)


_default_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    return _default_hasher.hash(password)


def verify_password(password: str, stored_hash: str) -> bool:
    return _default_hasher.verify(password, stored_hash)
