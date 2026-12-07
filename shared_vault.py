"""Bitwarden Password Manager with Hermes-scoped enrollment credentials."""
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
PROFILE_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
SESSION_KEY = re.compile(rb"[A-Za-z0-9+/=_-]{16,4096}")
MAX_CLI_OUTPUT = 32 * 1024 * 1024
CLIENT_ID = "HERMES_SHARED_BITWARDEN_CLIENT_ID"
CLIENT_SECRET = "HERMES_SHARED_BITWARDEN_CLIENT_SECRET"
MASTER_PASSWORD = "HERMES_SHARED_BITWARDEN_MASTER_PASSWORD"


def hermes_credential(name: str) -> str | None:
    from agent.secret_scope import UnscopedSecretError, get_secret

    try:
        return get_secret(name)
    except UnscopedSecretError:
        raise VaultError("Hermes could not resolve this profile’s Bitwarden credentials.") from None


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


def access_defaults(scope: str, revision: str | None = None) -> dict:
    return {"revision": revision, "profile_mode": "all", "profiles": [],
            "vault_scope": scope, "organization_id": None, "collection_ids": [],
            "write_collection_id": None, "include_dedicated": False}


def allows_item(policy: dict, item: dict, *, write: bool = False) -> bool:
    if not isinstance(item, dict) or item.get("type") != 1 or not isinstance(item.get("login"), dict):
        return False
    scope = policy["vault_scope"]
    if scope == "all":
        return True
    if not item.get("organizationId"):
        return scope == "dedicated" or (scope == "organization" and policy["include_dedicated"])
    if scope != "organization" or item.get("organizationId") != policy["organization_id"]:
        return False
    assigned = item.get("collectionIds")
    if not isinstance(assigned, list) or not assigned:
        return False
    selected = policy["collection_ids"]
    return all(cid in selected for cid in assigned) if write else any(cid in selected for cid in assigned)


def text_field(value: str, label: str, limit: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit or any(ord(c) < 32 for c in value):
        raise VaultError(f"Enter a valid {label}.")
    return value.strip()


class Vault:
    def __init__(self, root: Path, binary: str | None = None, *, profile: str | None = "default",
                 credential=hermes_credential):
        self.profile = profile
        self.credential = credential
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

    def secret(self, name: str, description: str, maximum: int) -> str:
        value = self.credential(name)
        if not isinstance(value, str) or not value or len(value) > maximum or "\x00" in value:
            raise VaultError(f"Set {description} in Hermes credentials for this profile.")
        return value

    def unlock(self, folder: Path, master_password: str | None = None) -> bytes:
        if master_password is None:
            master_password = self.secret(MASTER_PASSWORD, "the dedicated Bitwarden master password", 1024)
        key = self.native(folder, "unlock", "--raw", "--passwordenv", "HERMES_BW_ENROLL_PASSWORD",
                          extra={"HERMES_BW_ENROLL_PASSWORD": master_password},
                          error="Bitwarden could not unlock this account. Check its master password in Hermes.").strip()
        if not SESSION_KEY.fullmatch(key):
            raise VaultError("Bitwarden did not issue a usable session key.")
        return key

    def current(self, expected: str | None = None) -> Path:
        revision = self.active()
        if expected is not None and expected != revision:
            raise VaultError("The connection changed. Refresh status and try again.")
        if revision is None:
            raise VaultError("Connect a dedicated Hermes Bitwarden account first.")
        folder = self.generations / revision
        private_dir(folder)
        return folder

    def identity(self, folder: Path, key: bytes) -> dict:
        status = self.read_json(folder, "status", session=key)
        if (status.get("status") != "unlocked" or not isinstance(status.get("userId"), str)
                or not isinstance(status.get("userEmail"), str)):
            raise VaultError("Bitwarden could not verify the dedicated account.")
        return {
            "server": server_url(status.get("serverUrl") or "https://vault.bitwarden.com"),
            "email": status["userEmail"],
            "account_id": status["userId"],
        }

    def verified_session(self, folder: Path, *, expected: dict | None = None) -> bytes:
        stored = expected if expected is not None else json.loads(read_private(folder / "connection.json", 8192))
        key = self.unlock(folder)
        identity = self.identity(folder, key)
        if (identity["server"], identity["account_id"]) != (stored["server"], stored["account_id"]):
            raise VaultError("The unlocked account differs from the configured Bitwarden account.")
        return key

    def access(self, folder: Path) -> dict:
        try:
            return json.loads(read_private(folder / "access.json", 32 * 1024))
        except FileNotFoundError:
            # Preserve access on v0.1.0 connections until the operator saves a selection.
            return access_defaults("all")

    def authorize(self, folder: Path) -> dict:
        policy = self.access(folder)
        mode = policy["profile_mode"]
        allowed = mode == "all" or (mode == "selected" and self.profile in policy["profiles"])
        if not allowed or policy["vault_scope"] == "disabled":
            raise VaultError("This profile cannot use the shared vault. Check Hermes Bitwarden access settings.")
        return policy

    def snapshot(self, revision: str, session: bytes | None = None) -> dict:
        path = self.generations / revision
        private_dir(path)
        stored = json.loads(read_private(path / "connection.json", 8192))
        state = {"configured": True, "revision": revision, "cli_available": bool(self.binary),
                 "server": stored["server"], "email": stored["email"], "organizations": [],
                 "ready": False, "access": self.access(path)}
        try:
            if session is None:
                session = self.verified_session(path, expected=stored)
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
                            {"id": row["id"], "name": str(row.get("name") or "Collection")[:256],
                             "read_only": row.get("readOnly") is True}
                        )
            state["organizations"] = list(organizations.values())
            state["ready"] = True
        except VaultError as exc:
            state["notice"] = str(exc)
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            state["notice"] = "The vault could not be verified. Check the gateway CLI and reconnect if needed."
        return state

    def status(self):
        with self.locked():
            revision = self.active()
            if revision is None:
                return {"configured": False, "ready": False, "revision": None,
                        "cli_available": bool(self.binary), "organizations": []}
            return self.snapshot(revision)

    def enroll(self, *, server: str, revision: str | None) -> dict:
        server = server_url(server)
        with self.locked():
            old = self.active()
            if old != revision:
                raise VaultError("The connection changed. Refresh status before replacing it.")
            client_id = self.secret(CLIENT_ID, "the Bitwarden personal API client ID", 256)
            if not client_id.startswith("user."):
                raise VaultError("Use the personal API key of the dedicated Hermes account.")
            client_secret = self.secret(CLIENT_SECRET, "the Bitwarden personal API client secret", 512)
            master_password = self.secret(MASTER_PASSWORD, "the dedicated Bitwarden master password", 1024)
            new = secrets.token_hex(16)
            path = self.generations / new
            private_dir(path)
            try:
                self.native(path, "config", "server", server, error="Bitwarden could not configure this server.")
                self.native(path, "login", "--apikey", extra={"BW_CLIENTID": client_id, "BW_CLIENTSECRET": client_secret},
                            error="Bitwarden refused the API sign-in. Check the server and personal API key.")
                key = self.unlock(path, master_password)
                identity = self.identity(path, key)
                if identity["server"] != server:
                    raise VaultError("Bitwarden could not verify the configured server.")
                self.native(path, "sync", session=key, error="Bitwarden could not sync the dedicated account.")
                write_private(path / "connection.json", json.dumps(identity).encode())
                policy = access_defaults("dedicated", secrets.token_hex(16))
                if old:
                    previous = self.generations / old
                    prior_account = json.loads(read_private(previous / "connection.json", 8192))
                    prior_policy = self.access(previous)
                    if (prior_account["server"], prior_account["account_id"]) == (server, identity["account_id"]):
                        policy = prior_policy
                    else:
                        policy = access_defaults("disabled", secrets.token_hex(16))
                        policy.update(profile_mode=prior_policy["profile_mode"], profiles=prior_policy["profiles"])
                write_private(path / "access.json", json.dumps(policy).encode())
                result = self.snapshot(new, key)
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
            folder = self.current(expected)
            key = self.verified_session(folder)
            self.native(folder, "sync", session=key, error="Bitwarden could not refresh the shared vault.")
            return self.snapshot(folder.name, key)

    def update_access(self, expected: str, access_revision: str | None, settings: dict, profile_names: list[str]):
        with self.locked():
            if not isinstance(expected, str) or not REVISION.fullmatch(expected) or self.active() != expected:
                raise VaultError("The connection changed. Refresh before saving access.")
            folder = self.generations / expected
            private_dir(folder)
            previous = self.access(folder)
            if previous["revision"] != access_revision:
                raise VaultError("Access was updated elsewhere. Refresh before saving.")
            snapshot = self.snapshot(expected)

            profile_mode, profiles = settings["profile_mode"], settings["profiles"]
            if (profile_mode not in ("all", "selected") or not isinstance(profiles, list)
                    or any(not isinstance(name, str) or name not in profile_names for name in profiles)
                    or (profile_mode == "all" and profiles)):
                raise VaultError("Choose profiles from this Hermes gateway.")
            scope = settings["vault_scope"]
            org_id, collections = settings["organization_id"], settings["collection_ids"]
            write_id = settings["write_collection_id"]
            include_dedicated = settings["include_dedicated"]
            if not isinstance(include_dedicated, bool):
                raise VaultError("Choose whether to include the dedicated account’s own vault.")
            if scope == "organization":
                organization = next((org for org in snapshot["organizations"] if org["id"] == org_id), None)
                if not organization:
                    raise VaultError("Choose an organization available to the dedicated account.")
                available = {entry["id"]: entry for entry in organization["collections"]}
                if (not isinstance(collections, list) or not collections
                        or any(not isinstance(cid, str) or cid not in available for cid in collections)):
                    raise VaultError("Choose one or more collections from that organization.")
                if write_id == "dedicated":
                    if not include_dedicated:
                        raise VaultError("Include the dedicated account’s own vault before creating logins there.")
                elif write_id is not None and (write_id not in collections or available[write_id]["read_only"]):
                    raise VaultError("Choose an editable collection that Hermes can access.")
            elif (scope not in ("all", "dedicated", "disabled") or org_id is not None
                  or collections != [] or write_id is not None or include_dedicated):
                raise VaultError("Choose a vault scope.")
            policy = {"revision": secrets.token_hex(16), "profile_mode": profile_mode,
                      "profiles": sorted(set(profiles)), "vault_scope": scope,
                      "organization_id": org_id, "collection_ids": sorted(set(collections)),
                      "write_collection_id": write_id, "include_dedicated": include_dedicated}
            write_private(folder / "access.json", json.dumps(policy).encode())
            snapshot["access"] = policy
            return snapshot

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
            folder = self.current()
            policy = self.authorize(folder)
            key = self.verified_session(folder)
            self.native(folder, "sync", session=key, error="Bitwarden could not refresh the shared vault.")
            items = self.read_json(folder, "list", "items", session=key)
            return [project(item, policy) for item in items if allows_item(policy, item) and matches_origin(item, site)]

    def save_login(self, url: str, name: str, username: str):
        site = origin(url)
        name = text_field(name, "login name")
        username = text_field(username, "username")
        with self.locked():
            folder = self.current()
            policy = self.authorize(folder)
            key = self.verified_session(folder)
            self.native(folder, "sync", session=key, error="Bitwarden could not refresh the shared vault.")
            items = self.read_json(folder, "list", "items", session=key)
            if any(allows_item(policy, item) and matches_origin(item, site)
                   and str(item["login"].get("username") or "").casefold() == username.casefold() for item in items):
                raise VaultError("The allowed vault already has a login for that exact site and username.")
            organization_id = None
            collection_ids = []
            if policy["vault_scope"] == "organization":
                if not policy["write_collection_id"]:
                    raise VaultError("Choose a destination collection in Hermes Bitwarden settings to create logins.")
                if policy["write_collection_id"] != "dedicated":
                    organization_id = policy["organization_id"]
                    collection_ids = [policy["write_collection_id"]]
            item = self.read_json(folder, "get", "template", "item", session=key)
            item.update({"organizationId": organization_id, "collectionIds": collection_ids})
            item.update({"type": 1, "name": name, "login": {"username": username,
                         "password": generate_password(),
                         "uris": [{"uri": site, "match": 3}, {"uri": f"^{re.escape(site)}(?:[/?#]|$)", "match": 4}]}})
            saved = self.read_json(folder, "create", "item", session=key, stdin=encode(item),
                                   error="Bitwarden could not confirm creation. Sync before retrying.")
            if ((saved.get("organizationId") or None) != organization_id
                    or (saved.get("collectionIds") or []) != collection_ids):
                raise VaultError("Bitwarden returned an unexpected destination. Check the vault before retrying.")
            return project(saved, policy)

    def rename_login(self, item_id: str, name: str):
        item_id = identifier(item_id)
        name = text_field(name, "login name")
        with self.locked():
            folder = self.current()
            policy = self.authorize(folder)
            key = self.verified_session(folder)
            self.native(folder, "sync", session=key, error="Bitwarden could not refresh the shared vault.")
            item = self.read_json(folder, "get", "item", item_id, session=key)
            if item.get("id") != item_id or not allows_item(policy, item, write=True):
                raise VaultError("The login is outside this profile's allowed vault scope for edits.")
            item["name"] = name
            saved = self.read_json(folder, "edit", "item", item_id, session=key, stdin=encode(item),
                                   error="Bitwarden could not confirm the edit. Check item permissions and sync.")
            return project(saved, policy)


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


def project(item: dict, policy: dict) -> dict:
    collection_ids = item.get("collectionIds") or []
    if policy["vault_scope"] == "organization":
        collection_ids = [cid for cid in collection_ids if cid in policy["collection_ids"]]
    return {"id": identifier(item.get("id")), "name": str(item.get("name") or "")[:256],
            "username": str((item.get("login") or {}).get("username") or "")[:256],
            "organization_id": item.get("organizationId"), "collection_ids": collection_ids}


def generate_password() -> str:
    groups = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!@#%_-")
    values = [secrets.choice(group) for group in groups]
    values.extend(secrets.choice("".join(groups)) for _ in range(20))
    secrets.SystemRandom().shuffle(values)
    return "".join(values)


def encode(item: dict) -> bytes:
    return base64.b64encode(json.dumps(item).encode()) + b"\n"


def profile_at(root: Path, home: Path) -> str | None:
    home = home.resolve()
    if home == root:
        return "default"
    if home.parent == root / "profiles" and PROFILE_NAME.fullmatch(home.name) and home.name != "default":
        return home.name
    return None


def available_profiles(root: Path, is_live) -> list[str]:
    try:
        homes = sorted((root / "profiles").iterdir())
    except (FileNotFoundError, PermissionError):
        return ["default"]
    return ["default", *(
        home.name for home in homes
        if not home.is_symlink() and profile_at(root, home) == home.name and is_live(home)
    )]


def shared_vault() -> Vault:
    from hermes_constants import get_default_hermes_root, get_hermes_home, named_profile_is_live

    home = get_hermes_home().resolve()
    root = get_default_hermes_root(home=home).resolve()
    profile = profile_at(root, home)
    if profile not in (None, "default") and not named_profile_is_live(home):
        profile = None
    return Vault(root, profile=profile)
