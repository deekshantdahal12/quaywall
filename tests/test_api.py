import time

import pytest
from fastapi.testclient import TestClient

from firewall.api import create_app
from firewall.store import Store

HEADERS = {"X-Quaywall-Token": "good"}


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "log.db")


@pytest.fixture
def client(store):
    return TestClient(create_app(store, "good"), base_url="http://127.0.0.1")


def waiting(store, seconds=30):
    return store.add(session="s", tool="send_data", args={"body": "<script>alert(1)</script>"},
                     decision="ASK", status="WAITING", reason="r", rules=["x"], severity="medium",
                     sources=[], risk=0, expires=time.time() + seconds)


def test_token_is_required(client, store):
    event = waiting(store)
    for headers in ({}, {"X-Quaywall-Token": "bad"}):
        assert client.get("/api/events", headers=headers).status_code == 401
        assert client.post(f"/api/events/{event}/answer", json={"answer": "APPROVED"},
                           headers=headers).status_code == 401
    assert store.status(event) == "WAITING"


def test_other_host_names_are_refused(client):
    assert client.get("/api/events", headers={**HEADERS, "Host": "evil.test"}).status_code == 400


def test_answer_works_only_once(client, store):
    url = f"/api/events/{waiting(store)}/answer"
    assert client.post(url, json={"answer": "ALLOWED"}, headers=HEADERS).status_code == 422
    assert client.post(url, json={"answer": "DENIED"}, headers=HEADERS).status_code == 200
    assert client.post(url, json={"answer": "APPROVED"}, headers=HEADERS).status_code == 409
    assert client.get("/api/events", headers=HEADERS).json()[0]["status"] == "DENIED"


def test_expired_request_cannot_be_approved(client, store):
    event = waiting(store, seconds=-1)
    response = client.post(f"/api/events/{event}/answer", json={"answer": "APPROVED"}, headers=HEADERS)
    assert response.status_code == 409
    assert client.get("/api/events", headers=HEADERS).json()[0]["status"] == "EXPIRED"


def test_untrusted_text_is_json_and_page_has_a_content_policy(client, store):
    waiting(store)
    response = client.get("/api/events", headers=HEADERS)
    assert response.headers["content-type"] == "application/json"
    assert "default-src 'self'" in response.headers["content-security-policy"]


def test_dashboard_never_renders_raw_html():
    from firewall.api import DASHBOARD
    files = list((DASHBOARD.parent / "src").glob("*.js*"))
    assert len(files) >= 4
    for file in files:
        source = file.read_text(encoding="utf-8")
        for danger in ("dangerouslySetInnerHTML=", "innerHTML =", "href=", "src="):
            assert danger not in source


def test_tool_review_needs_the_hash_that_was_shown(client, store):
    store.save_tool("t", "hash2", {"name": "t"}, [], approved=False)
    review = lambda **body: client.post("/api/tools/t/review", json=body, headers=HEADERS).status_code
    assert client.get("/api/tools").status_code == 401
    assert client.post("/api/tools/t/review", json={"hash": "hash2", "approve": True}).status_code == 401
    assert review(hash="hash1", approve=True) == 409
    assert review(hash="hash2", approve=True) == 200
    assert client.get("/api/tools", headers=HEADERS).json()[0]["usable"]


def test_status_and_attacks(client, store):
    assert client.get("/api/status", headers=HEADERS).json() is None
    store.start_session("s", "monitor", "strict", ["a", "b"])
    assert client.get("/api/status", headers=HEADERS).json()["servers"] == ["a", "b"]
    assert client.get("/api/attacks", headers=HEADERS).json() == []


def test_many_threads_can_use_the_store(store):
    """The dashboard sends several requests at once, and they share one database connection."""
    from concurrent.futures import ThreadPoolExecutor
    for number in range(100):
        waiting(store)
        store.save_tool(f"t{number}", "h", {"name": "t"}, [], approved=True)

    def use(number):
        assert len(store.recent()) == 100 and len(store.tools()) == 100
        assert store.tool(f"t{number % 100}")["hash"] == "h" and store.last_session() is None

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(use, range(400)))
