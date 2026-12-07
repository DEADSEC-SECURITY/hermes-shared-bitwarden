import importlib.util
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from fake_bw import (
    CLIENT_ID, CLIENT_SECRET, COLLECTION, COLLECTION_OTHER, DENIED, ITEM, KEY, MASTER_PASSWORD,
    ORG, ORG_OTHER_ITEM, PASSWORD, PERSONAL, READ_ONLY, SHARED_EDIT,
)
from shared_vault import (
    CLIENT_ID as CLIENT_ID_KEY, CLIENT_SECRET as CLIENT_SECRET_KEY,
    MASTER_PASSWORD as MASTER_PASSWORD_KEY, Vault, VaultError, available_profiles, hermes_credential,
    matches_origin, origin,
)

REPO = Path(__file__).resolve().parents[1]
FAKE = REPO / "tests" / "fake_bw.py"
ENROLLMENT = {"server": "https://vault.example.test", "revision": None}


PROFILES = ["default", "career", "other"]
ORGANIZATION_SCOPE = {
    "profile_mode": "selected", "profiles": ["career"], "vault_scope": "organization",
    "organization_id": ORG, "collection_ids": [COLLECTION], "write_collection_id": COLLECTION,
    "include_dedicated": False,
}


class VaultTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.credentials = {
            CLIENT_ID_KEY: CLIENT_ID, CLIENT_SECRET_KEY: CLIENT_SECRET, MASTER_PASSWORD_KEY: MASTER_PASSWORD,
        }
        self.vault = self.profile_vault()
        environment = patch.dict(os.environ, {"UNRELATED_TEST_PROVIDER_SECRET": "should-be-filtered"})
        environment.start()
        self.addCleanup(environment.stop)

    def profile_vault(self, profile="default"):
        return Vault(self.root, str(FAKE), profile=profile, credential=self.credentials.get)

    def enroll(self):
        account = self.vault.enroll(**ENROLLMENT)
        self.assertTrue(account["ready"])
        self.assertEqual(account["organizations"][0]["collections"][0],
                         {"id": COLLECTION, "name": "Sample collection", "read_only": False})
        for value in (CLIENT_SECRET, MASTER_PASSWORD, KEY, PASSWORD):
            self.assertNotIn(value, json.dumps(account))
        return account["revision"]

    def select_access(self, revision, **options):
        access = self.vault.status()["access"]
        account = self.vault.update_access(revision, access["revision"],
                                           {**ORGANIZATION_SCOPE, **options}, PROFILES)
        return account["access"]

    def test_hermes_credentials_reopen_connection_without_a_persisted_session(self):
        self.assertFalse(self.vault.status()["configured"])
        revision = self.enroll()
        self.credentials[CLIENT_SECRET_KEY] = "bad-secret"
        with self.assertRaisesRegex(VaultError, "refused the API sign-in"):
            self.vault.enroll(**{**ENROLLMENT, "revision": revision})
        reloaded = self.profile_vault()
        result = reloaded.status()
        self.assertEqual(result["revision"], revision)
        self.assertTrue(result["ready"])
        self.assertEqual([entry.name for entry in reloaded.generations.iterdir()], [revision])
        self.assertEqual(reloaded.pointer.stat().st_mode & 0o777, 0o600)
        self.assertFalse((reloaded.generations / revision / "session").exists())
        with self.assertRaisesRegex(VaultError, "connection changed"):
            reloaded.disconnect("0" * 32)
        del self.credentials[MASTER_PASSWORD_KEY]
        self.assertFalse(reloaded.status()["ready"])
        with self.assertRaisesRegex(VaultError, "Set the dedicated Bitwarden master password"):
            reloaded.list_logins("https://site.example")
        self.assertFalse(reloaded.disconnect(revision)["configured"])
        self.assertEqual(list(reloaded.generations.iterdir()), [])

    def test_secret_resolver_uses_hermes_scope(self):
        import sys
        from types import ModuleType
        from unittest.mock import Mock

        agent = ModuleType("agent")
        scope = ModuleType("agent.secret_scope")
        scope.UnscopedSecretError = type("UnscopedSecretError", (RuntimeError,), {})
        scope.get_secret = Mock(return_value=MASTER_PASSWORD)
        agent.secret_scope = scope
        with patch.dict(sys.modules, {"agent": agent, "agent.secret_scope": scope}):
            self.assertEqual(hermes_credential(MASTER_PASSWORD_KEY), MASTER_PASSWORD)
            scope.get_secret.assert_called_once_with(MASTER_PASSWORD_KEY)
            scope.get_secret.side_effect = scope.UnscopedSecretError("Never show this in an error")
            with self.assertRaisesRegex(VaultError, "could not resolve") as exc:
                hermes_credential(MASTER_PASSWORD_KEY)
            self.assertNotIn("Never show", str(exc.exception))

    def test_lookup_creation_and_edit_preserve_privacy(self):
        self.enroll()
        self.assertEqual(self.vault.list_logins("https://site.example/account")[0]["id"], PERSONAL)
        self.assertEqual(self.vault.list_logins("https://site.example.test"), [])
        self.assertEqual(self.vault.list_logins("https://site.example:8443"), [])
        saved = self.vault.save_login("https://test.example/join", "New login", "tester")
        self.assertEqual(saved, self.vault.list_logins("https://test.example/signin")[0])
        with self.assertRaisesRegex(VaultError, "already has a login"):
            self.vault.save_login("https://test.example", "Duplicate", "TESTER")
        renamed = self.vault.rename_login(PERSONAL, "Rename dedicated login")
        self.assertEqual(renamed["name"], "Rename dedicated login")
        self.assertIsNone(renamed["organization_id"])
        self.assertNotIn(PASSWORD, json.dumps(renamed))

    def test_selected_profiles_and_collections_govern_tools(self):
        revision = self.enroll()
        policy = self.select_access(revision)
        allowed = self.profile_vault("career")
        unknown = self.profile_vault(None)
        assert policy["revision"]
        matching = allowed.list_logins("https://site.example")
        self.assertEqual({item["id"] for item in matching}, {ITEM, SHARED_EDIT})
        self.assertTrue(all(item["collection_ids"] == [COLLECTION] for item in matching))
        self.assertNotIn(PASSWORD, json.dumps(matching))
        for vault in (self.vault, unknown):
            with self.assertRaisesRegex(VaultError, "This profile cannot"):
                vault.list_logins("https://site.example")
            with self.assertRaisesRegex(VaultError, "This profile cannot"):
                vault.rename_login(ITEM, "Unavailable")
        for item_id in (DENIED, ORG_OTHER_ITEM, PERSONAL):
            with self.assertRaisesRegex(VaultError, "outside"):
                allowed.rename_login(item_id, "Unavailable")
        with self.assertRaisesRegex(VaultError, "outside"):
            allowed.rename_login(SHARED_EDIT, "Also lives in an excluded collection")
        self.assertEqual(allowed.rename_login(ITEM, "Allowed edit")["name"], "Allowed edit")
        created = allowed.save_login("https://test.example/join", "New shared login", "tester")
        self.assertEqual((created["organization_id"], created["collection_ids"]), (ORG, [COLLECTION]))
        self.select_access(revision, include_dedicated=True, write_collection_id="dedicated")
        self.assertIn(PERSONAL, {item["id"] for item in allowed.list_logins("https://site.example")})
        self.select_access(revision, collection_ids=[READ_ONLY], write_collection_id=None)
        with self.assertRaisesRegex(VaultError, "outside"):
            allowed.rename_login(ITEM, "Unavailable after revocation")

    def test_access_update_validation_and_account_replacement(self):
        revision = self.enroll()
        for options in ({"collection_ids": [COLLECTION_OTHER]}, {"write_collection_id": DENIED},
                        {"collection_ids": [READ_ONLY], "write_collection_id": READ_ONLY},
                        {"profiles": ["unknown"]}):
            with self.subTest(options=options), self.assertRaises(VaultError):
                self.select_access(revision, **options)
        self.select_access(revision, write_collection_id=None)
        allowed = self.profile_vault("career")
        with self.assertRaisesRegex(VaultError, "destination collection"):
            allowed.save_login("https://write.example", "New", "tester")
        new = self.vault.enroll(**{**ENROLLMENT, "revision": revision})
        self.assertEqual(new["access"]["collection_ids"], [COLLECTION])
        replacement = self.vault.enroll(**{**ENROLLMENT, "revision": new["revision"],
                                           "server": "https://other-vault.example.test"})
        self.assertEqual(replacement["access"]["vault_scope"], "disabled")
        self.assertEqual(replacement["access"]["profiles"], ["career"])
        with self.assertRaisesRegex(VaultError, "This profile cannot"):
            allowed.list_logins("https://site.example")

    def test_existing_connection_keeps_scope_until_saved(self):
        revision = self.enroll()
        (self.vault.generations / revision / "access.json").unlink()
        self.assertEqual(self.vault.status()["access"]["vault_scope"], "all")
        self.assertIn(ITEM, {item["id"] for item in self.vault.list_logins("https://site.example")})
        self.select_access(revision)
        with self.assertRaisesRegex(VaultError, "This profile cannot"):
            self.vault.list_logins("https://site.example")

    def test_legacy_session_is_ignored_and_cleaned_after_reconnect(self):
        revision = self.enroll()
        legacy = self.vault.generations / revision / "session"
        legacy.write_text(KEY)
        legacy.chmod(0o600)
        master_password = self.credentials.pop(MASTER_PASSWORD_KEY)
        self.assertFalse(self.vault.status()["ready"])
        self.assertTrue(legacy.exists())
        self.credentials[MASTER_PASSWORD_KEY] = master_password
        new = self.vault.enroll(**{**ENROLLMENT, "revision": revision})
        self.assertTrue(new["ready"])
        self.assertFalse(legacy.exists())
        self.assertFalse((self.vault.generations / new["revision"] / "session").exists())

    def test_live_cli_identity_must_match_the_enrolled_account(self):
        revision = self.enroll()
        folder = self.vault.generations / revision
        (folder / "cli" / "fake-account").write_text("unexpected-account")
        self.assertFalse(self.vault.status()["ready"])
        with self.assertRaisesRegex(VaultError, "differs from the configured"):
            self.vault.list_logins("https://site.example")

    def test_dashboard_profiles_exclude_stale_and_unrelated_paths(self):
        profiles = self.root.resolve() / "profiles"
        profiles.mkdir()
        for name in ("career", "other", "invalid name"):
            (profiles / name).mkdir()
        (profiles / "alias").symlink_to(profiles / "career", target_is_directory=True)
        self.assertEqual(
            available_profiles(self.root.resolve(), lambda home: home.name != "other"),
            ["default", "career"],
        )

    def test_origin_normalizes_default_port_and_rejects_confusing_urls(self):
        self.assertEqual(origin("https://Site.Example:443/login"), "https://site.example")
        for url in ("http://site.example", "https://user@site.example", "https://site.example\\@wrong.test",
                    "https://site.example:0", "https://invalid host"):
            with self.subTest(url=url), self.assertRaises(VaultError):
                origin(url)
        item = {"type": 1, "login": {"uris": [{"match": 5, "uri": "https://site.example"}]}}
        self.assertFalse(matches_origin(item, "https://site.example"))

    def test_dashboard_api_redacts_credentials_and_rejects_stale_writes(self):
        spec = importlib.util.spec_from_file_location("plugin_api", REPO / "dashboard" / "plugin_api.py")
        api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api)
        api.service.shared_vault = lambda: api.service.Vault(self.root, str(FAKE), credential=self.credentials.get)
        api.profile_names = lambda: PROFILES
        app = FastAPI()
        app.include_router(api.router)
        with TestClient(app) as client:
            response = client.get("/connection")
            self.assertFalse(response.json()["account"]["configured"])
            self.assertEqual(response.headers.get("cache-control"), "no-store")
            for payload in ({**ENROLLMENT, "revision": MASTER_PASSWORD}, {**ENROLLMENT, "client_secret": CLIENT_SECRET}):
                response = client.post("/enroll", json=payload)
                self.assertEqual(response.status_code, 400)
                self.assertNotIn(MASTER_PASSWORD, response.text)
                self.assertNotIn(CLIENT_SECRET, response.text)
            wrong_type = client.post("/enroll", content=json.dumps(ENROLLMENT))
            self.assertEqual(wrong_type.status_code, 400)
            response = client.post("/enroll", json=ENROLLMENT)
            account = response.json()["account"]
            self.assertTrue(account["ready"])
            self.assertNotIn(MASTER_PASSWORD, response.text)
            self.assertNotIn(CLIENT_SECRET, response.text)
            self.assertEqual(account["profiles"], PROFILES)
            access_body = {**ORGANIZATION_SCOPE, "revision": account["revision"],
                           "access_revision": account["access"]["revision"]}
            granted = client.post("/access", json=access_body)
            self.assertEqual(granted.json()["account"]["access"]["profiles"], ["career"])
            stale_access = client.post("/access", json=access_body)
            self.assertIn("updated elsewhere", stale_access.json()["error"])
            stale = client.post("/disconnect", json={"revision": "a" * 32})
            self.assertFalse(stale.json()["ok"])
            refreshed = client.post("/sync", json={"revision": account["revision"]})
            self.assertTrue(refreshed.json()["account"]["ready"])
            disconnected = client.post("/disconnect", json={"revision": account["revision"]})
            self.assertFalse(disconnected.json()["account"]["configured"])


if __name__ == "__main__":
    unittest.main()
