"""The protected log, users and roles, alerts and reports."""

import sqlite3

import pytest
from fastapi.testclient import TestClient

from firewall import users
from firewall.api import create_app
from firewall.store import Store
from tests.test_api import waiting

PASSWORD = "a long test password"


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "log.db")


@pytest.fixture
def client(store):
    return TestClient(create_app(store, "link"), base_url="http://127.0.0.1")


def head(token):
    return {"X-Quaywall-Token": token}


def by_hand(tmp_path, *statements):
    """Change the log file the way an intruder would, without Quaywall."""
    db = sqlite3.connect(tmp_path / "log.db")
    for statement in statements:
        assert db.execute(statement).rowcount > 0
    db.commit()
    db.close()


def fill(store):
    page = store.add(session="s", tool="read_web_page", args={"url": "http://news.test/"}, decision="ALLOW",
                     status="ALLOWED", reason="r", rules=["x"], severity="info", sources=[], risk=0, taint="page")
    bad = store.add(session="s", tool="send_data", args={"body": "``` ![x](http://evil.test/x.png) <img src=x>"},
                    decision="BLOCK", status="BLOCKED", reason="r", rules=["x"], severity="high",
                    sources=["page"], risk=0, cause=page, evidence=[])
    return page, bad


# --- log ---------------------------------------------------------------------

def test_untouched_log_passes(store):
    page, _ = fill(store)
    store.answer(waiting(store), "DENIED", "ann")
    store.set_alert(page, "CONFIRMED", "ann")
    store.add_note(page, "ann", "hello")
    store.save_user("ann", "x", "viewer")
    store.save_user("ann", "y", "admin")
    assert store.remove_user("ann")
    store.save_tool("t", "h", {"name": "t"}, [], approved=False)
    store.start_session("s", "enforce", "balanced", ["a"])
    assert store.verify()["ok"], store.verify()


@pytest.mark.parametrize("statements,expected", [
    (["UPDATE events SET status = 'ALLOWED' WHERE id = 2"], "Row 2 in events was changed"),
    (["DELETE FROM events WHERE id = 2"], "Row 2 in events was deleted"),
    (["INSERT INTO users VALUES ('eve', 'x', 'admin')"], "Row eve in users was changed or added"),
    (["DELETE FROM journal WHERE seq = 1"], "journal was changed"),
    (["UPDATE journal SET row_hash = 'x' WHERE seq = 2"], "journal was changed"),
    (["UPDATE journal SET row_hash = 'deleted' WHERE seq = 2", "DELETE FROM events WHERE id = 2"], "journal was changed"),
])
def test_changes_by_hand_are_found(store, tmp_path, statements, expected):
    fill(store)
    by_hand(tmp_path, *statements)
    result = store.verify()
    assert not result["ok"] and expected in result["problems"][0]


def test_only_a_checkpoint_shows_that_the_end_was_cut_off(store, tmp_path):
    fill(store)
    checkpoint = store.verify()["checkpoint"]
    by_hand(tmp_path, "DELETE FROM events WHERE id = 2", "DELETE FROM journal WHERE seq = 2")
    assert store.verify()["ok"]
    assert not store.verify(checkpoint)["ok"]
    waiting(store)  # new entries after the cut do not hide it
    assert not store.verify(checkpoint)["ok"]
    assert not store.verify("nonsense")["ok"]


def test_two_programs_can_write_the_same_log(store, tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    other = Store(tmp_path / "log.db")
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda n: waiting(store if n % 2 else other), range(100)))
    assert store.verify()["ok"] and store.verify()["entries"] == 100


def test_a_missing_key_is_an_error(store, tmp_path):
    fill(store)
    store.close()
    (tmp_path / "log.db.key").unlink()
    with pytest.raises(ValueError, match="cannot be trusted"):
        Store(tmp_path / "log.db")


# --- users -------------------------------------------------------------------

@pytest.fixture
def people(store, client):
    saved = users.hash_password(PASSWORD)
    for role in users.ROLES:
        store.save_user(role, saved, role)
    return {role: head(client.post("/api/login", json={"name": role, "password": PASSWORD}).json()["token"])
            for role in users.ROLES}


def test_roles(client, store, people):
    page, _ = fill(store)
    store.save_tool("t", "h", {"name": "t"}, [], approved=False)
    actions = {  # path, body, lowest role
        f"/api/attacks/{page}/status": ({"status": "CONFIRMED"}, "analyst"),
        f"/api/attacks/{page}/notes": ({"text": "hello"}, "analyst"),
        "/api/tools/t/review": ({"hash": "h", "approve": True}, "admin"),
    }
    for path, (body, lowest) in actions.items():
        assert client.post(path, json=body).status_code == 401
        for role in users.ROLES:
            allowed = users.ROLES.index(role) >= users.ROLES.index(lowest)
            assert client.post(path, json=body, headers=people[role]).status_code == (200 if allowed else 403)
    event = waiting(store)
    answer = lambda role: client.post(f"/api/events/{event}/answer", json={"answer": "APPROVED"}, headers=people[role])
    assert answer("viewer").status_code == 403 and store.status(event) == "WAITING"
    assert answer("analyst").status_code == 200 and store.recent()[0]["answered_by"] == "analyst"


def test_every_api_path_needs_a_sign_in(client):
    open_paths = {"/api/login", "/api/logout"}
    checked = 0
    for route in client.app.routes:
        path = getattr(route, "path", "")
        if path.startswith("/api/") and path not in open_paths:
            url = path.replace("{event_id}", "1").replace("{alert_id}", "1").replace("{name}", "t")
            body = {"answer": "DENIED", "status": "NEW", "text": "x", "hash": "h", "approve": False}
            for method in route.methods - {"HEAD"}:
                assert client.request(method, url, json=body).status_code == 401, path
                checked += 1
    assert checked >= 10


def test_link_stops_working_when_there_are_users(client, store):
    assert client.get("/api/me", headers=head("link")).json()["role"] == "admin"
    store.save_user("ann", users.hash_password(PASSWORD), "viewer")
    assert client.get("/api/me", headers=head("link")).status_code == 401


def test_removed_user_changed_role_and_new_password_count_at_once(client, store, people):
    me = lambda role: client.get("/api/me", headers=people[role])
    store.save_user("admin", store.users()["admin"]["password"], "viewer")
    assert me("admin").json()["role"] == "viewer"
    store.remove_user("viewer")
    assert me("viewer").status_code == 401
    store.save_user("analyst", users.hash_password("another password"), "analyst")
    assert me("analyst").status_code == 401


def test_sign_out_and_session_end(client, people, monkeypatch):
    client.post("/api/logout", headers=people["admin"])
    assert client.get("/api/me", headers=people["admin"]).status_code == 401
    now = users.time.time()
    monkeypatch.setattr(users.time, "time", lambda: now + users.SESSION_SECONDS + 1)
    assert client.get("/api/me", headers=people["viewer"]).status_code == 401


def test_guessing_is_slowed_down(client, store, monkeypatch):
    monkeypatch.setattr(users, "_scrypt", lambda password, salt: password)  # quick for this test
    store.save_user("ann", "00:right", "viewer")
    sign_in = lambda password: client.post("/api/login", json={"name": "ann", "password": password}).status_code
    assert [sign_in("wrong") for _ in range(5)] == [401] * 5
    assert sign_in("right") == 401
    now = users.time.time()
    monkeypatch.setattr(users.time, "time", lambda: now + users.LOCK_SECONDS + 1)
    assert sign_in("right") == 200


def test_password_is_not_saved():
    one, two = users.hash_password(PASSWORD), users.hash_password(PASSWORD)
    assert PASSWORD not in one and one != two and users.password_matches(PASSWORD, one)


# --- alerts ------------------------------------------------------------------

def test_status_notes_and_search(client, store):
    page, _ = fill(store)
    link = head("link")
    client.post(f"/api/attacks/{page}/status", json={"status": "FALSE_ALARM"}, headers=link)
    client.post(f"/api/attacks/{page}/notes", json={"text": "checked, password=hunter2"}, headers=link)
    alert = client.get("/api/attacks?q=CHECKED", headers=link).json()[0]
    assert alert["status"] == "FALSE_ALARM" and alert["notes"][0]["author"] == "owner"
    assert "hunter2" not in str(alert)
    assert client.get("/api/attacks?q=nothing", headers=link).json() == []
    assert client.post("/api/attacks/99/status", json={"status": "NEW"}, headers=link).status_code == 404
    assert client.post(f"/api/attacks/{page}/status", json={"status": "x"}, headers=link).status_code == 422


def test_event_search_takes_text_literally_and_keeps_waiting_actions(client, store):
    fill(store)
    found = lambda q: [e["tool"] for e in client.get("/api/events", params={"q": q}, headers=head("link")).json()]
    assert found("NEWS.test") == ["read_web_page"] and found("%") == [] and found("' OR 1=1 --") == []
    waiting(store)
    assert found("NEWS.test") == ["send_data", "read_web_page"]


def test_block_without_untrusted_content_is_an_alert_too(client, store):
    event = store.add(session="s", tool="send_data", args={}, decision="BLOCK", status="BLOCKED", reason="canary",
                      rules=["canary"], severity="critical", sources=[], risk=0)
    alert, = client.get("/api/attacks", headers=head("link")).json()
    assert alert["id"] == event and alert["source"] is None and alert["critical"]
    assert client.get(f"/api/attacks/{event}/report", headers=head("link")).status_code == 200


def test_report_keeps_attacker_text_inside_code_blocks(client, store):
    page, _ = fill(store)
    store.add_note(page, "ann", "````\n# fake heading")
    text = client.get(f"/api/attacks/{page}/report", headers=head("link")).text
    outside, fence = [], None
    for line in text.splitlines():
        ticks = len(line) - len(line.lstrip("`"))
        if fence is None and ticks >= 3:
            fence = ticks
        elif fence is not None and ticks >= fence and line.strip("`") == "":
            fence = None
        elif fence is None:
            outside.append(line)
    assert fence is None and "evil.test" in text
    assert not any(bad in "\n".join(outside) for bad in ("evil.test", "<img", "fake heading"))
    assert "Log check: passed" in text


def test_dashboard_notices_a_cut_log(client, store, tmp_path):
    fill(store)
    check = lambda: client.get("/api/log-check", headers=head("link")).json()["ok"]
    assert check()
    by_hand(tmp_path, "DELETE FROM events WHERE id = 2", "DELETE FROM journal WHERE seq = 2")
    assert not check() and not check()
