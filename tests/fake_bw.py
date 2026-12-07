#!/usr/bin/env python3
"""Offline stand-in for the official Password Manager CLI."""
import base64
import json
import os
from pathlib import Path
import sys

ACCOUNT = "b7cd5a00-efb8-485c-ad87-3b3893accfe0"
ITEM = "b7cd5a00-efb8-485c-ad87-3b3893accfe1"
OTHER = "b7cd5a00-efb8-485c-ad87-3b3893accfe2"
ORG = "b7cd5a00-efb8-485c-ad87-3b3893accfe3"
COLLECTION = "b7cd5a00-efb8-485c-ad87-3b3893accfe4"
READ_ONLY = "b7cd5a00-efb8-485c-ad87-3b3893accfe5"
DENIED = "b7cd5a00-efb8-485c-ad87-3b3893accfe6"
SHARED_EDIT = "b7cd5a00-efb8-485c-ad87-3b3893accfe7"
ORG_OTHER = "b7cd5a00-efb8-485c-ad87-3b3893accfe8"
COLLECTION_OTHER = "b7cd5a00-efb8-485c-ad87-3b3893accfe9"
ORG_OTHER_ITEM = "b7cd5a00-efb8-485c-ad87-3b3893accfea"
PERSONAL = "b7cd5a00-efb8-485c-ad87-3b3893accfeb"
KEY = "offline-session-looks-like-cli-base64"
PASSWORD = "offline-fixture-password"
CLIENT_ID = "user.offline-fixture"
CLIENT_SECRET = "offline-fixture-secret"
MASTER_PASSWORD = "offline-fixture-master"


def main():
    args = sys.argv[1:]
    assert args.pop() == "--nointeraction"
    assert "UNRELATED_TEST_PROVIDER_SECRET" not in os.environ
    folder = Path(os.environ["BITWARDENCLI_APPDATA_DIR"])
    config = folder / "fake-server"
    saved = folder / "fake-items"
    fixture = {"id": ITEM, "name": "Shared sample", "type": 1, "organizationId": ORG,
               "collectionIds": [COLLECTION],
               "login": {"password": PASSWORD, "totp": "offline-seed", "username": "tester",
                         "uris": [{"uri": "https://site.example/login", "match": 0}]}}
    if args[:2] == ["config", "server"]:
        config.write_text(args[2])
        return
    if args == ["login", "--apikey"]:
        if (os.environ.get("BW_CLIENTID"), os.environ.get("BW_CLIENTSECRET")) != (CLIENT_ID, CLIENT_SECRET):
            sys.exit("untrusted native output")
        return
    if args == ["unlock", "--raw", "--passwordenv", "HERMES_BW_ENROLL_PASSWORD"]:
        if os.environ.get("HERMES_BW_ENROLL_PASSWORD") != MASTER_PASSWORD:
            sys.exit("untrusted native output")
        print(KEY)
        return
    assert os.environ.get("BW_SESSION") == KEY
    assert not any(key in os.environ for key in ("BW_CLIENTID", "BW_CLIENTSECRET", "HERMES_BW_ENROLL_PASSWORD"))
    if args == ["status"]:
        account_override = folder / "fake-account"
        output = {"status": "unlocked", "serverUrl": config.read_text(),
                  "userEmail": "hermes@example.test",
                  "userId": account_override.read_text() if account_override.exists() else ACCOUNT}
    elif args == ["sync"]:
        return
    elif args == ["list", "organizations"]:
        output = [{"id": ORG, "name": "Sample organization", "private": "omit"},
                  {"id": ORG_OTHER, "name": "Second organization"}]
    elif args == ["list", "collections"]:
        output = [
            {"id": COLLECTION, "name": "Sample collection", "organizationId": ORG},
            {"id": READ_ONLY, "name": "Read-only collection", "organizationId": ORG, "readOnly": True},
            {"id": COLLECTION_OTHER, "name": "Different organization collection", "organizationId": ORG_OTHER},
        ]
    elif args == ["get", "template", "item"]:
        output = {"type": 1}
    else:
        items = json.loads(saved.read_text()) if saved.exists() else [
            fixture,
            {**fixture, "id": DENIED, "collectionIds": [READ_ONLY]},
            {**fixture, "id": SHARED_EDIT, "collectionIds": [COLLECTION, READ_ONLY]},
            {**fixture, "id": ORG_OTHER_ITEM, "organizationId": ORG_OTHER, "collectionIds": [COLLECTION_OTHER]},
            {**fixture, "id": PERSONAL, "organizationId": None, "collectionIds": []},
        ]
        if args == ["list", "items"]:
            output = items
        elif args[:2] in (["get", "item"], ["get", "password"], ["get", "totp"]):
            item = next(item for item in items if item["id"] == args[2])
            if args[1] in ("password", "totp"):
                print(item["login"]["password"] if args[1] == "password" else "123456")
                return
            output = item
        else:
            output = json.loads(base64.b64decode(sys.stdin.buffer.read()))
            if args == ["create", "item"]:
                output.update(id=OTHER)
                items.append(output)
            else:
                assert args == ["edit", "item", output["id"]]
                items = [output if item["id"] == output["id"] else item for item in items]
            saved.write_text(json.dumps(items))
    print(json.dumps(output))


if __name__ == "__main__":
    main()
