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


async def account(method, *args, **kwargs):
    def run():
        return getattr(service.shared_vault(), method)(*args, **kwargs)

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
    revision = value.get("revision")
    if revision is not None and (not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{32}", revision)):
        return None
    return value


@router.get("/connection")
async def status():
    return await account("status")


@router.post("/enroll")
async def enroll(request: Request):
    value = await form(request, {"server", "client_id", "client_secret", "master_password", "revision"})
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
