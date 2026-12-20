"""Encryption of secrets at rest (SMTP password, bot tokens, registry credentials).

The key comes from SECRET_KEY or is generated once into <data>/.secret_key (mode 600).
This protects secrets in DB copies/backups; it can not protect against someone who
has both the database and the key file.
"""
from __future__ import annotations

import base64
import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken

PREFIX = "enc:v1:"


class SecretBox:
    def __init__(self, data_dir: str, secret_key: str = ""):
        if secret_key:
            key = base64.urlsafe_b64encode(hashlib.sha256(secret_key.encode()).digest())
        else:
            path = os.path.join(data_dir, ".secret_key")
            if os.path.exists(path):
                with open(path, "rb") as f:
                    key = f.read().strip()
            else:
                key = Fernet.generate_key()
                os.makedirs(data_dir, exist_ok=True)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(key)
        self._f = Fernet(key)

    def encrypt(self, value: str) -> str:
        if not value:
            return ""
        if value.startswith(PREFIX):
            return value
        return PREFIX + self._f.encrypt(value.encode()).decode()

    def decrypt(self, value: str) -> str:
        if not value or not isinstance(value, str):
            return value or ""
        if not value.startswith(PREFIX):
            return value
        try:
            return self._f.decrypt(value[len(PREFIX):].encode()).decode()
        except InvalidToken:
            return ""
