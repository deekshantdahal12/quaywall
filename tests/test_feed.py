import time

import httpx
import pytest

from firewall.feed import send_new
from firewall.store import Store
from tests.test_api import waiting

URL = "http://127.0.0.1:8000/api/v1/events"


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "log.db")


def add(store, **more):
    return store.add(**{"session": "s", "tool": "send_data", "args": {"body": "x"}, "decision": "BLOCK",
                        "status": "BLOCKED", "reason": "r", "rules": ["x"], "severity": "high",
                        "sources": [], "risk": 0} | more)


def platform(answers, got):
    def reply(request):
        got.append(request)
        return httpx.Response(next(answers))
    return httpx.Client(transport=httpx.MockTransport(reply))


def test_nothing_is_lost_or_sent_twice(store):
    for _ in range(3):
        add(store)
    got = []
    with platform(iter([200, 500, 200, 200]), got) as http:
        with pytest.raises(httpx.HTTPError):
            send_new(store, http, URL, wait=0)
        assert send_new(store, http, URL, wait=0) == 2
        assert send_new(store, http, URL, wait=0) == 0
    ids = [httpx.Response(200, content=request.content).json()["record_id"] for request in got]
    assert ids == [1, 2, 2, 3] and store.verify()["ok"]


def test_new_and_waiting_actions_are_sent_later(store):
    add(store)
    event = waiting(store)
    add(store)
    with platform(iter([200] * 9), []) as http:
        assert send_new(store, http, URL) == 0          # all of them are too new
        assert send_new(store, http, URL, wait=0) == 1  # stops at the one that waits
        store.answer(event, "DENIED", "ann")
        assert send_new(store, http, URL, wait=0) == 2


def test_event_has_the_fields_of_the_platform(store):
    add(store)
    got = []
    with platform(iter([200]), got) as http:
        send_new(store, http, URL, wait=0)
    event = httpx.Response(200, content=got[0].content).json()
    assert event["source"] == "quaywall" and event["process"] == "send_data"
    assert store.verify()["checkpoint"].split(":")[0] in event["raw_json"]
