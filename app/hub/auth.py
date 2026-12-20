"""Portal authentication: users, password hashing (scrypt), server-side sessions, throttling."""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import secrets
import threading
import time
from collections import defaultdict, deque

from ..core.db import DB
from ..core.util import now, sha256_hex

log = logging.getLogger("shipshape.auth")

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
MIN_PASSWORD = 10


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, maxmem=128 * 1024 * 1024, dklen=32)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64), n=int(n), r=int(r), p=int(p),
                            maxmem=128 * 1024 * 1024, dklen=len(base64.b64decode(hash_b64)))
        return hmac.compare_digest(dk, base64.b64decode(hash_b64))
    except (ValueError, TypeError):
        return False


def password_problem(password: str) -> str | None:
    if len(password or "") < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters"
    if password.lower() in ("password123", "adminadmin", "shipshape123", "1234567890"):
        return "Password is too common"
    return None


class Throttle:
    """Sliding-window failure counter per key (IP)."""

    def __init__(self, limit: int = 10, window: int = 900):
        self.limit = limit
        self.window = window
        self._fails: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def blocked(self, key: str) -> bool:
        with self._lock:
            q = self._fails[key]
            cutoff = time.time() - self.window
            while q and q[0] < cutoff:
                q.popleft()
            return len(q) >= self.limit

    def fail(self, key: str) -> None:
        with self._lock:
            self._fails[key].append(time.time())

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)


class Auth:
    COOKIE = "shipshape_session"

    def __init__(self, db: DB, session_days: int = 7):
        self.db = db
        self.session_days = session_days
        self.login_throttle = Throttle(10, 900)
        self.agent_throttle = Throttle(30, 900)

    # ------------------------------------------------------------ users
    def has_users(self) -> bool:
        return bool(self.db.scalar("SELECT COUNT(*) FROM users"))

    def create_user(self, username: str, password: str) -> None:
        self.db.execute("INSERT INTO users(username, pw_hash, created_at) VALUES (?,?,?)",
                        (username.strip(), hash_password(password), now()))

    def set_password(self, user_id: int, password: str) -> None:
        self.db.execute("UPDATE users SET pw_hash=? WHERE id=?", (hash_password(password), user_id))
        self.db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))

    def check_login(self, username: str, password: str) -> dict | None:
        row = self.db.one("SELECT * FROM users WHERE username=?", (username.strip(),))
        if not row:
            verify_password(password, hash_password("timing-equaliser"))
            return None
        return row if verify_password(password, row["pw_hash"]) else None

    # ------------------------------------------------------------ setup token
    def setup_token(self, data_dir: str) -> str:
        """One-time token required to create the first admin (printed to the log and written to a file)."""
        token = self.db.kv_get("meta", "setup_token")
        if not token:
            token = secrets.token_urlsafe(12)
            self.db.kv_set("meta", "setup_token", token)
        path = os.path.join(data_dir, "setup-token.txt")
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(token + "\n")
            os.chmod(path, 0o600)
        except OSError:
            pass
        return token

    def check_setup_token(self, token: str) -> bool:
        stored = self.db.kv_get("meta", "setup_token")
        return bool(stored) and hmac.compare_digest(stored, token or "")

    def consume_setup_token(self, token: str, data_dir: str) -> bool:
        if not self.check_setup_token(token):
            return False
        self.db.kv_del("meta", "setup_token")
        try:
            os.remove(os.path.join(data_dir, "setup-token.txt"))
        except OSError:
            pass
        return True

    # ------------------------------------------------------------ sessions
    def create_session(self, user_id: int, ip: str, ua: str) -> str:
        token = secrets.token_urlsafe(32)
        t = now()
        self.db.execute("INSERT INTO sessions(token_hash, user_id, created_at, expires_at, last_seen, ip, user_agent) VALUES (?,?,?,?,?,?,?)",
                        (sha256_hex(token), user_id, t, t + self.session_days * 86400, t, ip, (ua or "")[:200]))
        return token

    def session_user(self, token: str | None) -> dict | None:
        if not token:
            return None
        h = sha256_hex(token)
        row = self.db.one("SELECT s.*, u.username FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash=?", (h,))
        if not row or row["expires_at"] < now():
            return None
        if now() - row["last_seen"] > 300:   # sliding expiry, written at most every 5 minutes
            self.db.execute("UPDATE sessions SET last_seen=?, expires_at=? WHERE token_hash=?",
                            (now(), now() + self.session_days * 86400, h))
        return {"id": row["user_id"], "username": row["username"]}

    def end_session(self, token: str | None) -> None:
        if token:
            self.db.execute("DELETE FROM sessions WHERE token_hash=?", (sha256_hex(token),))

    def sessions(self, user_id: int) -> list[dict]:
        return self.db.query("SELECT created_at, last_seen, ip, user_agent, expires_at FROM sessions WHERE user_id=? ORDER BY last_seen DESC",
                             (user_id,))
