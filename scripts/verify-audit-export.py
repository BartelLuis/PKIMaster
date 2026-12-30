#!/usr/bin/env python3
"""Independently verify a PKIMaster audit export.

Checks the hash-chain continuity and checkpoint of a `pkimaster-audit-v1`
export without importing any PKIMaster code, so tampering must defeat two
independent implementations. With `--secret KEY_ENCRYPTION_SECRET` every
exported event_mac is additionally verified, which authenticates each event
individually (required for incremental `since` exports whose first
previous_hash anchor is not part of the file).

Usage:
    python scripts/verify-audit-export.py export.json [--secret <secret>]

Exits 0 when the export is consistent, 1 otherwise.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys

FIELDS = ("id", "created_at", "actor_id", "actor_name", "action", "object_type", "object_id", "detail", "remote_addr")
ZERO = "0" * 64
KEY_INFO = b"PKIMaster audit chain v1"


def chain_key(secret: str) -> bytes:
    return hmac.digest(str(secret).encode(), KEY_INFO, "sha256")


def digest(record, previous: str) -> str:
    payload = json.dumps({name: record[name] for name in FIELDS}, sort_keys=True,
                         ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256((previous + "\n" + payload).encode()).hexdigest()


def verify(export: dict, secret: str | None) -> tuple[bool, list[str]]:
    problems: list[str] = []
    events = export.get("events")
    if export.get("format") != "pkimaster-audit-v1" or not isinstance(events, list):
        return False, ["Not a pkimaster-audit-v1 export."]
    previous = ZERO if export.get("since_id", 0) == 0 and events and events[0].get("previous_hash") == ZERO else None
    last_id, count = 0, 0
    for event in events:
        if not all(field in event for field in (*FIELDS, "previous_hash", "event_hash")):
            problems.append(f"Event {event.get('id', '?')} is missing chain fields.")
            break
        if event["id"] <= last_id:
            problems.append(f"Event ids are not strictly increasing at {event['id']}.")
            break
        if previous is not None and event["previous_hash"] != previous:
            problems.append(f"Event {event['id']} does not chain onto its predecessor.")
            break
        expected = digest(event, event["previous_hash"])
        if expected != event["event_hash"]:
            problems.append(f"Event {event['id']} has an invalid event_hash.")
            break
        if secret is not None:
            if "event_mac" not in event:
                problems.append(f"Event {event['id']} has no event_mac; export with ?forensic=1 first.")
                break
            mac = hmac.new(chain_key(secret), event["event_hash"].encode(), "sha256").hexdigest()
            if not hmac.compare_digest(mac, event["event_mac"]):
                problems.append(f"Event {event['id']} failed authenticity verification.")
                break
        previous, last_id, count = expected, event["id"], count + 1
    checkpoint = export.get("checkpoint") or {}
    if events:
        if events[-1]["id"] == checkpoint.get("last_id") and previous != checkpoint.get("head_hash"):
            problems.append("The export head does not match the recorded checkpoint.")
        if export.get("since_id", 0) == 0 and count != checkpoint.get("event_count"):
            problems.append("The event count does not match the recorded checkpoint.")
    elif checkpoint.get("event_count") not in (None, 0) and export.get("since_id", 0) == 0:
        problems.append("A checked non-empty chain produced no exportable events.")
    return not problems, problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", help="JSON file produced by /security/audit-export")
    parser.add_argument("--secret", help="KEY_ENCRYPTION_SECRET for forensic (event_mac) verification")
    arguments = parser.parse_args()
    with open(arguments.export, encoding="utf-8") as handle:
        export = json.load(handle)
    okay, problems = verify(export, arguments.secret)
    if okay:
        print(f"OK: {len(export.get('events', []))} event(s) verified."
              + (" Authenticity (event_mac) verified against the provided secret." if arguments.secret else ""))
        return 0
    for problem in problems:
        print(f"VERIFICATION FAILED: {problem}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
