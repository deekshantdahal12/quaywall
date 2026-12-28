"""Local dashboard: shows the log and takes Approve/Deny answers.

python -m firewall.api --db FILE

Without users, the link printed in the terminal signs you in as admin. As soon as you add
users with firewall.users, that link stops working and everyone has to sign in.
"""

import argparse
import os
import secrets
from pathlib import Path
from typing import Literal

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from firewall import attacks
from firewall.redact import redact_text
from firewall.store import Store
from firewall.users import ROLES, Logins

HOST = "127.0.0.1"  # never reachable from other computers
DASHBOARD = Path(__file__).resolve().parent.parent / "dashboard" / "dist"


class Answer(BaseModel):
    answer: Literal["APPROVED", "DENIED"]


class SignIn(BaseModel):
    name: str = Field(max_length=100)
    password: str = Field(max_length=1000)


class AlertStatus(BaseModel):
    status: Literal["NEW", "INVESTIGATING", "CONFIRMED", "FALSE_ALARM"]


class Note(BaseModel):
    text: str = Field(min_length=1, max_length=2000)


class Review(BaseModel):
    hash: str
    approve: bool


def create_app(store: Store, token: str) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    # Stops DNS rebinding: a website that points its own name at 127.0.0.1.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[HOST])

    logins = Logins(store)
    seen = {"checkpoint": None}  # the newest log entry this dashboard has seen

    def need(role: str):
        """Other websites and the agent's own web tool have no token, so they cannot read the
        log or click Approve. The token is in a header, not a cookie, so browsers never add it."""
        def check(x_quaywall_token: str = Header("")) -> dict[str, str]:
            user = logins.user(x_quaywall_token)
            if not user and secrets.compare_digest(x_quaywall_token.encode(), token.encode()) and not store.users():
                user = {"name": "owner", "role": "admin"}
            if not user:
                raise HTTPException(401, "Sign in" if store.users() else
                                    "Open the dashboard with the link printed in the terminal.")
            if ROLES.index(user["role"]) < ROLES.index(role):
                raise HTTPException(403, f"This needs the role {role}. You are {user['role']}.")
            return user
        return Depends(check)

    def find_alert(alert_id: int) -> dict:
        for alert in attacks.alerts(store):
            if alert["id"] == alert_id:
                return alert
        raise HTTPException(404, "There is no such alert.")

    def check_log() -> dict:
        result = store.verify(seen["checkpoint"])
        if result["ok"]:
            seen["checkpoint"] = result["checkpoint"]
        return result

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.post("/api/login")
    def login(body: SignIn):
        session = logins.sign_in(body.name, body.password)
        if not session:
            raise HTTPException(401, "Wrong name or password. After 5 wrong tries, wait a minute.")
        return {"token": session}

    @app.post("/api/logout")
    def logout(x_quaywall_token: str = Header("")):
        logins.sign_out(x_quaywall_token)
        return {"ok": True}

    @app.get("/api/me")
    def me(user=need("viewer")):
        return user

    @app.get("/api/events", dependencies=[need("viewer")])
    def events(q: str = ""):
        return store.recent(search=q)

    @app.post("/api/events/{event_id}/answer")
    def answer(event_id: int, body: Answer, user=need("analyst")):
        if not store.answer(event_id, body.answer, user["name"]):
            raise HTTPException(409, "This request already has an answer or ran out of time.")
        return {"ok": True}

    @app.get("/api/status", dependencies=[need("viewer")])
    def status():
        return store.last_session()

    @app.get("/api/log-check", dependencies=[need("viewer")])
    def log_check():
        return check_log()

    @app.get("/api/attacks", dependencies=[need("viewer")])
    def attack_timelines(q: str = ""):
        return attacks.alerts(store, q)

    @app.post("/api/attacks/{alert_id}/status")
    def alert_status(alert_id: int, body: AlertStatus, user=need("analyst")):
        find_alert(alert_id)
        store.set_alert(alert_id, body.status, user["name"])
        return {"ok": True}

    @app.post("/api/attacks/{alert_id}/notes")
    def add_note(alert_id: int, body: Note, user=need("analyst")):
        find_alert(alert_id)
        store.add_note(alert_id, user["name"], redact_text(body.text, None, limit=2000))
        return {"ok": True}

    @app.get("/api/attacks/{alert_id}/report", dependencies=[need("viewer")])
    def incident_report(alert_id: int):
        return PlainTextResponse(attacks.report(find_alert(alert_id), check_log()))

    @app.get("/api/tools", dependencies=[need("viewer")])
    def tools():
        return store.tools()

    @app.post("/api/tools/{name}/review")
    def review(name: str, body: Review, user=need("admin")):
        if not store.review_tool(name, body.hash, body.approve, user["name"]):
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
    store = Store(options.db)
    print(f"Dashboard: http://{HOST}:{options.port}/  (sign in)" if store.users()
          else f"Dashboard: {link(options.port, token)}", flush=True)
    uvicorn.run(create_app(store, token), host=HOST, port=options.port, log_level="warning")


if __name__ == "__main__":
    main()
