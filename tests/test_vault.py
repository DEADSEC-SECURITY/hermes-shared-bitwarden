import importlib.util
import json
import os
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from fake_bw import CLIENT_ID, CLIENT_SECRET, COLLECTION, ITEM, KEY, MASTER_PASSWORD, ORG, PASSWORD
from shared_vault import Vault, VaultError, matches_origin, origin

REPO = Path(__file__).resolve().parents[1]
FAKE = REPO / "tests" / "fake_bw.py"
BRIDGE = runpy.run_path(str(REPO / "bin" / "hermes-bitwarden-bw"))
ENROLLMENT = {
    "server": "https://vault.example.test", "client_id": CLIENT_ID,
    "client_secret": CLIENT_SECRET, "master_password": MASTER_PASSWORD, "revision": None,
}


class VaultTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.vault = Vault(self.root, str(FAKE))
        environment = patch.dict(os.environ, {"UNRELATED_TEST_PROVIDER_SECRET": "should-be-filtered"})
        environment.start()
        self.addCleanup(environment.stop)

    def enroll(self):
        account = self.vault.enroll(**ENROLLMENT)
        self.assertTrue(account["ready"])
        self.assertEqual(account["organizations"],
                         [{"id": ORG, "name": "Sample organization", "collections": [
                             {"id": COLLECTION, "name": "Sample collection"}]}])
        for value in (CLIENT_SECRET, MASTER_PASSWORD, KEY, PASSWORD):
            self.assertNotIn(value, json.dumps(account))
        return account["revision"]

    def test_shared_session_survives_restarts_and_failed_reconnect(self):
        self.assertFalse(self.vault.status()["configured"])
        revision = self.enroll()
        replacement = {**ENROLLMENT, "revision": revision, "client_secret": "bad-secret"}
        with self.assertRaisesRegex(VaultError, "refused the API sign-in"):
            self.vault.enroll(**replacement)
        reloaded = Vault(self.root, str(FAKE))
        self.assertEqual(reloaded.status()["revision"], revision)
        self.assertEqual([entry.name for entry in reloaded.generations.iterdir()], [revision])
        private_paths = [reloaded.pointer, reloaded.generations / revision / "session"]
        for path in private_paths:
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(VaultError, "connection changed"):
            reloaded.disconnect("0" * 32)
        private_paths[1].unlink()
        self.assertFalse(reloaded.status()["ready"])
        self.assertFalse(reloaded.disconnect(revision)["configured"])
        self.assertEqual(list(reloaded.generations.iterdir()), [])

    def test_lookup_creation_and_edit_preserve_privacy(self):
        self.enroll()
        self.assertEqual(self.vault.list_logins("https://site.example/account")[0]["id"], ITEM)
        self.assertEqual(self.vault.list_logins("https://site.example.test"), [])
        self.assertEqual(self.vault.list_logins("https://site.example:8443"), [])
        saved = self.vault.save_login("https://test.example/join", "New login", "tester")
        self.assertEqual(saved, self.vault.list_logins("https://test.example/signin")[0])
        with self.assertRaisesRegex(VaultError, "already has a login"):
            self.vault.save_login("https://test.example", "Duplicate", "TESTER")
        renamed = self.vault.rename_login(ITEM, "Rename shared login")
        self.assertEqual(renamed["name"], "Rename shared login")
        self.assertEqual(renamed["organization_id"], ORG)
        self.assertNotIn(PASSWORD, json.dumps(renamed))
        self.assertEqual(BRIDGE["execute"](self.vault, ["get", "password", ITEM]).strip().decode(), PASSWORD)

    def test_bridge_only_lists_projected_login_metadata(self):
        self.assertEqual(json.loads(BRIDGE["execute"](self.vault, ["status"]))["status"], "unauthenticated")
        self.enroll()
        self.assertEqual(json.loads(BRIDGE["execute"](self.vault, ["status"]))["status"], "unlocked")
        items = json.loads(BRIDGE["execute"](self.vault, ["list", "items"]))
        self.assertEqual(items[0]["id"], ITEM)
        self.assertEqual(set(items[0]["login"]), {"username", "uris"})
        with self.assertRaises(VaultError):
            BRIDGE["execute"](self.vault, ["get", "item", ITEM])
        with self.assertRaisesRegex(VaultError, "valid Bitwarden item ID"):
            BRIDGE["execute"](self.vault, ["get", "password", "--session"])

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
        api.service.shared_vault = lambda: api.service.Vault(self.root, str(FAKE))
        app = FastAPI()
        app.include_router(api.router)
        with TestClient(app) as client:
            response = client.get("/connection")
            self.assertFalse(response.json()["account"]["configured"])
            self.assertEqual(response.headers.get("cache-control"), "no-store")
            for payload in ({**ENROLLMENT, "revision": MASTER_PASSWORD}, {**ENROLLMENT, "extra": CLIENT_SECRET}):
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
            stale = client.post("/disconnect", json={"revision": "a" * 32})
            self.assertFalse(stale.json()["ok"])
            refreshed = client.post("/sync", json={"revision": account["revision"]})
            self.assertTrue(refreshed.json()["account"]["ready"])
            disconnected = client.post("/disconnect", json={"revision": account["revision"]})
            self.assertFalse(disconnected.json()["account"]["configured"])


if __name__ == "__main__":
    unittest.main()
