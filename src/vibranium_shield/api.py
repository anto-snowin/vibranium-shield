"""HTTP API and dashboard.

Requests carry file contents, never paths, so a caller cannot read files on the server. Without
VSHIELD_API_TOKEN the API only answers requests from this computer.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
from importlib.resources import files as package_files
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from . import __version__, reports
from .drift import DriftItem, detect
from .lineage import Lineage
from .llm import LLMError, NebiusProposer
from .models import HealResult, ScanResult
from .remediation import heal
from .scanner import kind_of, scan_files

MAX_BODY = 5_000_000
MAX_FILE = 200_000
MAX_TOTAL = 2_000_000
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def _is_local(host: str | None) -> bool:
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return host == "localhost"


def authorize(request: Request) -> None:
    token = os.environ.get("VSHIELD_API_TOKEN")
    if token:
        given = request.headers.get("authorization", "").removeprefix("Bearer ")
        if not secrets.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401, "Enter a valid API token.")
        return
    # The Host check stops a website from reaching this API through DNS rebinding.
    if not (request.client and _is_local(request.client.host) and _is_local(request.url.hostname)):
        raise HTTPException(403, "Set VSHIELD_API_TOKEN to allow access from other computers.")


app = FastAPI(title="Vibranium Shield", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
private = [Depends(authorize)]


@app.middleware("http")
async def guard(request: Request, call_next):
    if request.method == "POST":
        length = request.headers.get("content-length", "")
        if not length.isdigit():
            return JSONResponse({"detail": "Content-Length is required."}, 411)
        if int(length) > MAX_BODY:
            return JSONResponse({"detail": "The request is larger than 5 MB."}, 413)
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


class Files(BaseModel):
    files: dict[str, str] = Field(min_length=1, max_length=200)
    target: str = Field("dashboard", max_length=200)

    @field_validator("files")
    @classmethod
    def check(cls, value: dict[str, str]) -> dict[str, str]:
        if not any(kind_of(p) for p in value):
            raise ValueError("No supported files. Use .tf, .yml, .yaml or Dockerfile.")
        if any(len(t) > MAX_FILE for t in value.values()) or sum(map(len, value.values())) > MAX_TOTAL:
            raise ValueError("Files may have 200 KB each and 2 MB in total.")
        return value


class HealRequest(Files):
    use_llm: bool = False


class HealResponse(BaseModel):
    run_id: str
    result: HealResult


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "version": __version__, "token_required": bool(os.environ.get("VSHIELD_API_TOKEN"))}


@app.get("/api/config", dependencies=private)
def config() -> dict[str, Any]:
    llm = NebiusProposer.from_env()
    return {"models": llm.models if llm else []}


@app.post("/api/scan", dependencies=private)
def scan(body: Files) -> ScanResult:
    result = scan_files(body.files)
    Lineage().record_scan(body.target, result)
    return result


@app.post("/api/heal", dependencies=private)
def heal_files(body: HealRequest) -> HealResponse:
    llm = NebiusProposer.from_env() if body.use_llm else None
    if body.use_llm and llm is None:
        raise HTTPException(400, "Set NEBIUS_API_KEY on the server to use a model.")
    try:
        result = heal(body.files, llm)
    except LLMError as e:
        raise HTTPException(502, str(e)) from e
    run_id, _ = Lineage().record_heal(body.target, result)
    return HealResponse(run_id=run_id, result=result)


@app.post("/api/threat-model", dependencies=private, response_class=PlainTextResponse)
def threat_model(body: Files) -> str:
    return reports.threat_model(scan_files(body.files), body.target)


@app.post("/api/drift", dependencies=private)
def drift(plan: dict[str, Any]) -> list[DriftItem]:
    try:
        return detect(plan)
    except (ValueError, KeyError, AttributeError, TypeError) as e:
        raise HTTPException(422, str(e) if isinstance(e, ValueError) else "The plan is malformed.") from e


@app.get("/api/runs", dependencies=private)
def runs() -> list[dict[str, Any]]:
    return Lineage().runs()


@app.get("/api/runs/{run_id}", dependencies=private)
def run(run_id: str) -> list[dict[str, Any]]:
    events = Lineage().events(run_id)
    if not events:
        raise HTTPException(404, "There is no run with this id.")
    return events


@app.get("/api/lineage/verify", dependencies=private)
def verify() -> dict[str, Any]:
    return Lineage().verify()


ASSETS = {"app.js": "text/javascript", "app.css": "text/css"}


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return package_files(__package__).joinpath("static/index.html").read_text("utf-8")


@app.get("/static/{name}")
def asset(name: str) -> PlainTextResponse:
    if name not in ASSETS:
        raise HTTPException(404)
    text = package_files(__package__).joinpath("static", name).read_text("utf-8")
    return PlainTextResponse(text, media_type=ASSETS[name])
