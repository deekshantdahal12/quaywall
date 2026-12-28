"""Dashboard users.

python -m firewall.users --db FILE add NAME --role viewer|analyst|admin
python -m firewall.users --db FILE remove NAME
python -m firewall.users --db FILE list

viewer   can only look
analyst  can also approve or deny actions, and work on alerts
admin    can also approve tools
"""

import argparse
import getpass
import hashlib
import secrets
import threading
import time
from pathlib import Path

from firewall.store import Store

ROLES = ["viewer", "analyst", "admin"]  # each role can do everything the one before it can
SESSION_SECONDS = 8 * 3600
MAX_FAILURES = 5
LOCK_SECONDS = 60
SHORTEST_PASSWORD = 12


def _scrypt(password: str, salt: bytes) -> str:
    # scrypt is slow on purpose, so a stolen hash is hard to guess. The numbers are the
    # ones OWASP recommends for scrypt with 32 MB of memory.
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=3, maxmem=2**26).hex()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}:{_scrypt(password, salt)}"


def password_matches(password: str, saved: str) -> bool:
    salt, _, wanted = saved.partition(":")
    return secrets.compare_digest(_scrypt(password, bytes.fromhex(salt)), wanted)


class Logins:
    """Who is signed in. Only in memory, so a restart signs everyone out."""

    def __init__(self, store: Store):
        self.store = store
        self._sessions: dict[str, tuple[str, str, float]] = {}  # token -> name, password hash, end
        self._failures: dict[str, tuple[int, float]] = {}       # name -> count, time of the last one
        self._nobody = hash_password(secrets.token_hex())
        self._lock = threading.Lock()  # one try at a time, so parallel guesses are counted too

    def sign_in(self, name: str, password: str) -> str | None:
        with self._lock:
            count, last = self._failures.get(name, (0, 0))
            if time.time() - last > LOCK_SECONDS:
                count = 0
            user = self.store.users().get(name)
            # Do the same slow work for an unknown name, so the time does not show which names exist.
            correct = password_matches(password, user["password"] if user else self._nobody)
            if count >= MAX_FAILURES or not user or not correct:
                if count < MAX_FAILURES:
                    self._failures[name] = (count + 1, time.time())
                return None
            self._failures.pop(name, None)
            token = secrets.token_urlsafe(32)
            self._sessions[token] = (name, user["password"], time.time() + SESSION_SECONDS)
            return token

    def user(self, token: str) -> dict[str, str] | None:
        """Read the user again each time, so a removed user or a changed role counts at once."""
        name, password, end = self._sessions.get(token, ("", "", 0))
        user = self.store.users().get(name)
        if not user or user["password"] != password or time.time() > end:
            self._sessions.pop(token, None)
            return None
        return {"name": name, "role": user["role"]}

    def sign_out(self, token: str) -> None:
        self._sessions.pop(token, None)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("action", choices=["add", "remove", "list"])
    parser.add_argument("name", nargs="?", default="")
    parser.add_argument("--role", choices=ROLES)
    options = parser.parse_args()
    store = Store(options.db)
    if options.action == "list":
        for user in store.users().values():
            print(f"{user['name']}  {user['role']}")
        return 0
    if not options.name.strip():
        parser.error("give a name")
    if options.action == "remove":
        print("Removed." if store.remove_user(options.name) else "There is no such user.")
        return 0
    if not options.role:
        parser.error("give a --role")
    # Never on the command line: other programs and the command history can see that.
    password = getpass.getpass("Password: ")
    if len(password) < SHORTEST_PASSWORD or password != getpass.getpass("Again: "):
        print(f"Nothing saved. Type the same password twice, at least {SHORTEST_PASSWORD} characters.")
        return 1
    store.save_user(options.name, hash_password(password), options.role)
    print("Saved.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
