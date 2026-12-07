"""Hermes tools for the enrolled shared Bitwarden account."""
import json

from .shared_vault import VaultError, shared_vault


def handle(args, **_context):
    try:
        vault = shared_vault()
        action = args.get("action")
        if action == "find":
            return json.dumps({"items": vault.list_logins(args.get("url"))})
        if action == "create":
            return json.dumps({"item": vault.save_login(args.get("url"), args.get("name"), args.get("username"))})
        if action == "rename":
            return json.dumps({"item": vault.rename_login(args.get("item_id"), args.get("name"))})
        raise VaultError("Choose find, create, or rename.")
    except VaultError as exc:
        return json.dumps({"error": str(exc)})
    except (AttributeError, KeyError, OSError, TypeError, ValueError):
        return json.dumps({"error": "The shared Bitwarden operation could not be verified."})


def register(ctx):
    schema = {
        "name": "shared_bitwarden",
        "description": (
            "Find login metadata for an exact HTTPS site in the enrolled Hermes Bitwarden account, "
            "within this profile’s permitted vaults and collections. Call find before proposing a new website account "
            "or requesting a personal credential. Create generates and stores a new password "
            "to the configured destination without showing it. Rename edits a login label. The tool never returns passwords or codes. "
            "Use native Browser Vault for filling when the gateway supports the managed CLI integration."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["find", "create", "rename"]},
                "url": {"type": "string", "description": "HTTPS site for find or create."},
                "name": {"type": "string", "description": "Label for create or rename."},
                "username": {"type": "string", "description": "Account username for create."},
                "item_id": {"type": "string", "description": "Item ID from find, for rename."},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    }
    ctx.register_tool(name=schema["name"], toolset="shared_bitwarden", schema=schema, handler=handle)
