"""One Password Manager CLI session per Hermes root."""
from __future__ import annotations

import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import string
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from uuid import UUID

try:
    import fcntl
except ImportError:
    fcntl = None


class VaultError(Exception):
    """An operator-facing, credential-free diagnostic."""


ENV_KEYS = (
    "PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR",
)
REVISION = re.compile(r"[0-9a-f]{32}")
SESSION_KEY = re.compile(rb"[A-Za-z0-9+/=_-]{16,4096}")
MAX_CLI_OUTPUT = 32 * 1024 * 1024


def origin(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise VaultError("Enter a valid HTTPS URL.")
    if any(ord(char) <= 32 or ord(char) == 127 for char in value) or "\\" in value:
        raise VaultError("Enter a valid HTTPS URL.")
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port
        if parsed.scheme != "https" or not host or parsed.username is not None or parsed.password is not None:
            raise ValueError
        if ":" in host:
            import ipaddress
            host = f"[{ipaddress.IPv6Address(host)}]"
        else:
            host = host.encode("idna").decode("ascii").lower()
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9.])?", host) or ".." in host:
                raise ValueError
    except (ValueError, UnicodeError):
        raise VaultError("Enter a valid HTTPS URL.") from None
    if port == 0:
        raise VaultError("Enter a valid HTTPS port.")
    return f"https://{host}" + (f":{port}" if port not in (None, 443) else "")


def server_url(value: str) -> str:
    normalized = origin(value)
    parts = urlsplit(value)
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise VaultError("Enter the Bitwarden server origin without a path, query, or fragment.")
    return normalized


def private_dir(path: Path) -> None:
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise VaultError("The vault directory must belong to the gateway user and have mode 0700.")


def read_private(path: Path, maximum: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise VaultError("The vault state file is unsafe.")
        content = stream.read(maximum + 1)
        if len(content) > maximum:
            raise VaultError("The vault state file is invalid.")
        return content


def write_private(path: Path, content: bytes) -> None:
    fd, staged = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(staged, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(staged).unlink(missing_ok=True)


def identifier(value: str) -> str:
    try:
        return str(UUID(value))
    except (ValueError, AttributeError, TypeError):
        raise VaultError("Enter a valid Bitwarden item ID.") from None


def text_field(value: str, label: str, limit: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit or any(ord(c) < 32 for c in value):
        raise VaultError(f"Enter a valid {label}.")
    return value.strip()


class Vault:
    def __init__(self, root: Path, binary: str | None = None):
        self.directory = Path(root) / "hermes-shared-bitwarden"
        self.binary = binary or shutil.which("bw")
        self.pointer = self.directory / "active"
        self.generations = self.directory / "generations"

    @contextmanager
    def locked(self):
        if fcntl is None:
            raise VaultError("Run the plugin on a Linux or macOS Hermes gateway.")
        private_dir(self.directory)
        private_dir(self.generations)
        fd = os.open(self.directory / "operation.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            deadline = time.monotonic() + 8
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise VaultError("The shared vault is busy. Try again when the current operation finishes.") from None
                    time.sleep(0.08)
            yield
        finally:
            os.close(fd)

    def active(self) -> str | None:
        try:
            value = read_private(self.pointer, 64).decode("ascii")
        except FileNotFoundError:
            return None
        if not REVISION.fullmatch(value):
            raise VaultError("The vault state is invalid.")
        return value

    def native(self, folder: Path, *args: str, session: bytes | None = None,
               extra: dict | None = None, stdin: bytes | None = None, timeout: int = 28,
               error: str = "Bitwarden did not complete the operation.") -> bytes:
        if not self.binary:
            raise VaultError("Install the official Bitwarden Password Manager CLI on the Hermes gateway.")
        cli_data = folder / "cli"
        private_dir(cli_data)
        env = {key: os.environ[key] for key in ENV_KEYS if key in os.environ}
        env.update({"BITWARDENCLI_APPDATA_DIR": str(cli_data), "BW_NOINTERACTION": "true", "NO_COLOR": "1"})
        if session is not None:
            env["BW_SESSION"] = session.decode("ascii")
        if extra:
            env.update(extra)
        try:
            result = subprocess.run(
                [self.binary, *args, "--nointeraction"], input=stdin,
                stdin=subprocess.DEVNULL if stdin is None else None,
                capture_output=True, env=env, timeout=timeout, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise VaultError(error) from None
        if result.returncode or len(result.stdout) > MAX_CLI_OUTPUT:
            raise VaultError(error)
        return result.stdout

    def read_json(self, folder: Path, *args: str, **options):
        returned = self.native(folder, *args, **options)
        try:
            return json.loads(returned)
        except (UnicodeError, ValueError):
            raise VaultError("Bitwarden returned an invalid response.") from None

    def session(self, folder: Path) -> bytes:
        key = read_private(folder / "session", 4096).strip()
        if not SESSION_KEY.fullmatch(key):
            raise VaultError("Renew the Hermes Bitwarden session.")
        return key

    def current(self, expected: str | None = None):
        revision = self.active()
        if expected is not None and expected != revision:
            raise VaultError("The connection changed. Refresh status and try again.")
        if revision is None:
            raise VaultError("Enroll a dedicated Hermes Bitwarden account first.")
        folder = self.generations / revision
        private_dir(folder)
        return folder, self.session(folder)

    def snapshot(self, revision: str) -> dict:
        path = self.generations / revision
        private_dir(path)
        stored = json.loads(read_private(path / "connection.json", 8192))
        state = {"configured": True, "revision": revision, "cli_available": bool(self.binary),
                 "server": stored["server"], "email": stored["email"], "organizations": [], "ready": False}
        try:
            session = self.session(path)
            actual = self.read_json(path, "status", session=session)
            if (actual.get("status") != "unlocked" or
                    (actual.get("serverUrl") or "https://vault.bitwarden.com").rstrip("/") != stored["server"] or
                    actual.get("userId") != stored["account_id"]):
                state["notice"] = "The dedicated account needs to be reconnected."
                return state
            orgs = self.read_json(path, "list", "organizations", session=session)
            organizations = {
                row["id"]: {
                    "id": row["id"], "name": str(row.get("name") or "Organization")[:256],
                    "collections": [],
                }
                for row in orgs if isinstance(row, dict) and isinstance(row.get("id"), str)
            }
            if organizations:
                collections = self.read_json(path, "list", "collections", session=session)
                for row in collections:
                    if not isinstance(row, dict) or not isinstance(row.get("id"), str):
                        continue
                    org = organizations.get(row.get("organizationId"))
                    if org:
                        org["collections"].append(
                            {"id": row["id"], "name": str(row.get("name") or "Collection")[:256]}
                        )
            state["organizations"] = list(organizations.values())
            state["ready"] = True
        except (VaultError, OSError, ValueError, TypeError, AttributeError, KeyError):
            state["notice"] = "The vault could not be verified. Check the gateway CLI and reconnect if needed."
        return state

    def status(self):
        with self.locked():
            revision = self.active()
            if revision is None:
                return {"configured": False, "ready": False, "revision": None,
                        "cli_available": bool(self.binary), "organizations": []}
            return self.snapshot(revision)

    def enroll(self, *, server: str, client_id: str, client_secret: str,
               master_password: str, revision: str | None) -> dict:
        server = server_url(server)
        client_id = text_field(client_id, "personal API client ID")
        if not client_id.startswith("user."):
            raise VaultError("Use the personal API key of the dedicated Hermes account.")
        if not isinstance(client_secret, str) or not 1 <= len(client_secret) <= 512 or "\x00" in client_secret:
            raise VaultError("Enter the personal API client secret.")
        if not isinstance(master_password, str) or not 1 <= len(master_password) <= 1024 or "\x00" in master_password:
            raise VaultError("Enter the dedicated account's master password.")
        with self.locked():
            old = self.active()
            if old != revision:
                raise VaultError("The connection changed. Refresh status before replacing it.")
            new = secrets.token_hex(16)
            path = self.generations / new
            private_dir(path)
            try:
                self.native(path, "config", "server", server, error="Bitwarden could not configure this server.")
                self.native(path, "login", "--apikey", extra={"BW_CLIENTID": client_id, "BW_CLIENTSECRET": client_secret},
                            error="Bitwarden refused the API sign-in. Check the server and personal API key.")
                key = self.native(path, "unlock", "--raw", "--passwordenv", "HERMES_BW_ENROLL_PASSWORD",
                                  extra={"HERMES_BW_ENROLL_PASSWORD": master_password},
                                  error="Bitwarden could not unlock this account. Check its master password.").strip()
                if not SESSION_KEY.fullmatch(key):
                    raise VaultError("Bitwarden did not issue a usable session key.")
                actual = self.read_json(path, "status", session=key)
                account_email = actual.get("userEmail")
                account_id = actual.get("userId")
                if (actual.get("status") != "unlocked" or not isinstance(account_email, str) or
                        not isinstance(account_id, str) or
                        (actual.get("serverUrl") or "https://vault.bitwarden.com").rstrip("/") != server):
                    raise VaultError("Bitwarden could not verify the enrolled account.")
                self.native(path, "sync", session=key, error="Bitwarden could not sync the dedicated account.")
                write_private(path / "connection.json", json.dumps({"server": server, "email": account_email,
                                                                    "account_id": account_id}).encode())
                write_private(path / "session", key)
                result = self.snapshot(new)
                if not result["ready"]:
                    raise VaultError("Bitwarden could not verify the dedicated account and its organizations.")
                write_private(self.pointer, new.encode())
            finally:
                if self.active() != new:
                    shutil.rmtree(path)
            if old:
                shutil.rmtree(self.generations / old, ignore_errors=True)
            return result

    def sync(self, expected: str):
        with self.locked():
            folder, key = self.current(expected)
            self.native(folder, "sync", session=key, error="Bitwarden could not refresh the shared vault.")
            return self.snapshot(folder.name)

    def disconnect(self, expected: str):
        with self.locked():
            if not isinstance(expected, str) or not REVISION.fullmatch(expected) or self.active() != expected:
                raise VaultError("The connection changed. Refresh status before disconnecting it.")
            folder = self.generations / expected
            try:
                shutil.rmtree(folder)
            except FileNotFoundError:
                pass
            self.pointer.unlink()
            return {"configured": False, "ready": False, "revision": None,
                    "cli_available": bool(self.binary), "organizations": []}

    def list_logins(self, url: str):
        site = origin(url)
        with self.locked():
            folder, key = self.current()
            self.native(folder, "sync", session=key, error="Bitwarden could not refresh the shared vault.")
            items = self.read_json(folder, "list", "items", session=key)
        return [project(item) for item in items if matches_origin(item, site)]

    def save_login(self, url: str, name: str, username: str):
        site = origin(url)
        name = text_field(name, "login name")
        username = text_field(username, "username")
        with self.locked():
            folder, key = self.current()
            self.native(folder, "sync", session=key, error="Bitwarden could not refresh the shared vault.")
            items = self.read_json(folder, "list", "items", session=key)
            if any(matches_origin(item, site) and str(item["login"].get("username") or "").casefold() == username.casefold()
                   for item in items):
                raise VaultError("This account already has a login for that exact site and username.")
            item = self.read_json(folder, "get", "template", "item", session=key)
            item.update({"type": 1, "name": name, "login": {"username": username,
                         "password": generate_password(),
                         "uris": [{"uri": site, "match": 3}, {"uri": f"^{re.escape(site)}(?:[/?#]|$)", "match": 4}]}})
            saved = self.read_json(folder, "create", "item", session=key, stdin=encode(item),
                                   error="Bitwarden could not confirm creation. Sync before retrying.")
            return project(saved)

    def rename_login(self, item_id: str, name: str):
        item_id = identifier(item_id)
        name = text_field(name, "login name")
        with self.locked():
            folder, key = self.current()
            self.native(folder, "sync", session=key, error="Bitwarden could not refresh the shared vault.")
            item = self.read_json(folder, "get", "item", item_id, session=key)
            if item.get("id") != item_id or item.get("type") != 1:
                raise VaultError("The item is not a login.")
            item["name"] = name
            saved = self.read_json(folder, "edit", "item", item_id, session=key, stdin=encode(item),
                                   error="Bitwarden could not confirm the edit. Check item permissions and sync.")
            return project(saved)


def matches_origin(item: dict, site: str) -> bool:
    if not isinstance(item, dict) or item.get("type") != 1 or not isinstance(item.get("login"), dict):
        return False
    for uri in item["login"].get("uris") or []:
        if not isinstance(uri, dict) or uri.get("match") == 5:
            continue
        value = uri.get("uri")
        if uri.get("match") == 4:
            if value == f"^{re.escape(site)}(?:[/?#]|$)":
                return True
            continue
        try:
            if origin(value) == site:
                return True
        except VaultError:
            pass
    return False


def project(item: dict) -> dict:
    return {"id": identifier(item.get("id")), "name": str(item.get("name") or "")[:256],
            "username": str((item.get("login") or {}).get("username") or "")[:256],
            "organization_id": item.get("organizationId")}


def generate_password() -> str:
    groups = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!@#%_-")
    values = [secrets.choice(group) for group in groups]
    values.extend(secrets.choice("".join(groups)) for _ in range(20))
    secrets.SystemRandom().shuffle(values)
    return "".join(values)


def encode(item: dict) -> bytes:
    return base64.b64encode(json.dumps(item).encode()) + b"\n"


def shared_vault() -> Vault:
    from hermes_constants import get_default_hermes_root, get_hermes_home

    return Vault(get_default_hermes_root(home=get_hermes_home()))
