"""Authenticated Web and Desktop settings use the same gateway account."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool


spec = spec_from_file_location("_hermes_shared_bitwarden_service", Path(__file__).resolve().parents[1] / "shared_vault.py")
service = module_from_spec(spec)
spec.loader.exec_module(service)
LIMIT = 16 * 1024


def require_hosted_admission(request: Request):
    # Hosted Hermes passes its sensitive-route decision over a private IPC channel.
    # In-process requests have already passed the dashboard's auth middleware.
    if getattr(request.state, "hosted_http_authenticated", None) is False:
        raise HTTPException(status_code=401, detail="Unauthorized", headers={"Cache-Control": "no-store"})


router = APIRouter(dependencies=[Depends(require_hosted_admission)])


def reply(data, status=200):
    return JSONResponse(data, status_code=status, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


def profile_names():
    from hermes_constants import get_default_hermes_root, get_hermes_home, named_profile_is_live

    root = get_default_hermes_root(home=get_hermes_home()).resolve()
    return service.available_profiles(root, named_profile_is_live)


async def account(method, *args, **kwargs):
    def run():
        names = profile_names()
        if method == "update_access":
            kwargs["profile_names"] = names
        value = getattr(service.shared_vault(), method)(*args, **kwargs)
        value["profiles"] = names
        return value

    try:
        data = await run_in_threadpool(run)
    except service.VaultError as exc:
        return reply({"ok": False, "error": str(exc)})
    except (AttributeError, KeyError, OSError, TypeError, ValueError):
        return reply({"ok": False, "error": "The Hermes gateway could not verify the Bitwarden operation."})
    return reply({"ok": True, "account": data})


async def form(request: Request, fields: set[str]) -> dict | None:
    # Parse manually so FastAPI validation can never return fields containing credentials.
    if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
        return None
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > LIMIT:
            return None
        body.extend(chunk)
    try:
        value = json.loads(body)
    except (ValueError, UnicodeError):
        return None
    if not isinstance(value, dict) or set(value) != fields:
        return None
    for key in ("revision", "access_revision"):
        revision = value.get(key)
        if revision is not None and (not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{32}", revision)):
            return None
    return value


@router.get("/connection")
async def status():
    return await account("status")


@router.post("/enroll")
async def enroll(request: Request):
    value = await form(request, {"server", "revision"})
    if value is None:
        return reply({"ok": False, "error": "The enrollment form is invalid."}, 400)
    return await account("enroll", **value)


@router.post("/sync")
async def sync(request: Request):
    value = await form(request, {"revision"})
    if not value or value["revision"] is None:
        return reply({"ok": False, "error": "Refresh the enrolled connection first."}, 400)
    return await account("sync", value["revision"])


@router.post("/disconnect")
async def disconnect(request: Request):
    value = await form(request, {"revision"})
    if not value or value["revision"] is None:
        return reply({"ok": False, "error": "Refresh the enrolled connection first."}, 400)
    return await account("disconnect", value["revision"])



@router.post("/access")
async def update_access(request: Request):
    value = await form(request, {"revision", "access_revision", "profile_mode", "profiles", "vault_scope",
                                 "organization_id", "collection_ids", "write_collection_id", "include_dedicated"})
    if value is None or value["revision"] is None:
        return reply({"ok": False, "error": "Refresh the connection before saving access."}, 400)
    revision = value.pop("revision")
    access_revision = value.pop("access_revision")
    return await account("update_access", revision, access_revision, value)
