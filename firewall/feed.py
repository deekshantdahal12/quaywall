"""Sends finished actions to the threat hunting platform on this computer.

$env:QUAYWALL_FEED_TOKEN = "the same text as FEED_TOKEN on the platform"
python -m firewall.feed --db FILE

The platform first needs integrations/threat-hunting-platform.patch. Secrets are already hidden
in the log. The position is saved, so nothing is lost if the platform is off for a while.
"""

import argparse
import json
import os
import socket
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from firewall.store import Store

PLATFORM = "http://127.0.0.1:8000/api/v1/events"
WAIT_SECONDS = 5  # the text score is added shortly after an action starts
EVENT_ID = 9001   # our own number, not a Windows event


def convert(event: dict, checkpoint: str) -> dict:
    """Use the field names of the platform, so its hunt console can search our events."""
    extra = {key: event[key] for key in (
        "status", "severity", "reason", "rules", "sources", "findings", "risk", "answered_by")}
    return {
        "source": "quaywall", "event_id": EVENT_ID, "record_id": event["id"],
        "timestamp": datetime.fromtimestamp(event["time"], timezone.utc).isoformat(),
        "hostname": socket.gethostname(), "user": f"agent session {event['session']}",
        "process": event["tool"], "command_line": json.dumps(event["args"], ensure_ascii=False),
        # The platform keeps this copy, so it also proves how the log looked at this time.
        "raw_json": json.dumps(extra | {"log_checkpoint": checkpoint}, ensure_ascii=False),
    }


def send_new(store: Store, http: httpx.Client, url: str, wait: float = WAIT_SECONDS) -> int:
    """Send what is new and return how many. The position only moves after a success."""
    position = store.feed_position(url)
    events = store.finished_after(position, older_than=time.time() - wait)
    if not events:
        return 0
    check = store.verify()
    checkpoint = check["checkpoint"] if check["ok"] else "LOG CHECK FAILED"
    for event in events:
        http.post(url, json=convert(event, checkpoint)).raise_for_status()
        store.set_feed_position(url, event["id"])
    return len(events)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--url", default=PLATFORM)
    parser.add_argument("--once", action="store_true", help="send what is there, then stop")
    options = parser.parse_args()
    if urlsplit(options.url).hostname not in ("127.0.0.1", "localhost"):
        parser.error("the platform must run on this computer")
    token = os.environ.get("QUAYWALL_FEED_TOKEN")
    if not token:
        parser.error("set QUAYWALL_FEED_TOKEN first (see --help)")
    store = Store(options.db)
    with httpx.Client(headers={"X-Feed-Token": token}, timeout=10) as http:
        while True:
            try:
                if count := send_new(store, http, options.url):
                    print(f"Sent {count} actions.", flush=True)
            except httpx.HTTPError as error:
                print(f"Not sent, will try again: {error}", flush=True)
                if options.once:
                    raise SystemExit(1)
            if options.once:
                return
            time.sleep(WAIT_SECONDS)


if __name__ == "__main__":
    main()
