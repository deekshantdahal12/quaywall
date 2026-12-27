"""Local dashboard: shows the log and takes Approve/Deny answers.

python -m firewall.api --db FILE
"""

import argparse
import os
import secrets
from pathlib import Path
from typing import Literal

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

from firewall import attacks
from firewall.store import Store

HOST = "127.0.0.1"  # never reachable from other computers
DASHBOARD = Path(__file__).resolve().parent.parent / "dashboard" / "dist"


class Answer(BaseModel):
    answer: Literal["APPROVED", "DENIED"]


class Review(BaseModel):
    hash: str
    approve: bool


def create_app(store: Store, token: str) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    # Stops DNS rebinding: a website that points its own name at 127.0.0.1.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[HOST])

    def signed_in(x_quaywall_token: str = Header("")):
        # Other websites and the agent's own web tool do not know the token,
        # so they cannot read the log or click Approve.
        if not secrets.compare_digest(x_quaywall_token.encode(), token.encode()):
            raise HTTPException(401, "Open the dashboard with the link printed in the terminal.")

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/api/events", dependencies=[Depends(signed_in)])
    def events():
        return store.recent()

    @app.post("/api/events/{event_id}/answer", dependencies=[Depends(signed_in)])
    def answer(event_id: int, body: Answer):
        if not store.answer(event_id, body.answer):
            raise HTTPException(409, "This request already has an answer or ran out of time.")
        return {"ok": True}

    @app.get("/api/status", dependencies=[Depends(signed_in)])
    def status():
        return store.last_session()

    @app.get("/api/attacks", dependencies=[Depends(signed_in)])
    def attack_timelines():
        return attacks.build(store.recent(1000))

    @app.get("/api/tools", dependencies=[Depends(signed_in)])
    def tools():
        return store.tools()

    @app.post("/api/tools/{name}/review", dependencies=[Depends(signed_in)])
    def review(name: str, body: Review):
        if not store.review_tool(name, body.hash, body.approve):
            raise HTTPException(409, "This tool changed again. Look at the new version first.")
        return {"ok": True}

    if DASHBOARD.is_dir():
        app.mount("/", StaticFiles(directory=DASHBOARD, html=True))
    return app


def link(port: int, token: str) -> str:
    # The part after # is never sent to a server, so it stays out of web logs.
    return f"http://{HOST}:{port}/#token={token}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Quaywall dashboard")
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8765)
    options = parser.parse_args()
    token = os.environ.get("QUAYWALL_TOKEN") or secrets.token_urlsafe(24)
    print(f"Dashboard: {link(options.port, token)}", flush=True)
    uvicorn.run(create_app(Store(options.db), token), host=HOST, port=options.port, log_level="warning")


if __name__ == "__main__":
    main()
