"""S2-06: normalise CloudTrail logs and group them into sessions.

python scripts/build_sessions.py data/raw/cloudtrail
Writes data/events.jsonl (cleaned), data/sessions.csv (for labelling, has real
role names) and data/pseudonym_map.json. None of these should be committed.
"""
import argparse
import csv
import gzip
import hashlib
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

DEFAULT_ROLES = ["orders-worker", "reports-worker"]
DROP_EVENTS = {"DescribeAccountAttributes"}  # Stratus pre-attack check


def read_events(folder):
    """Return unique events from every CloudTrail file, skipping digests."""
    seen = {}
    for path in sorted(folder.rglob("*")):
        if "CloudTrail-Digest" in path.as_posix() or not path.name.endswith((".json", ".json.gz")):
            continue
        opener = gzip.open if path.name.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8") as handle:
            for event in json.load(handle).get("Records", []):
                seen[event["eventID"]] = event
    return sorted(seen.values(), key=lambda e: (e["eventTime"], e["eventID"]))


def identity_of(event):
    identity = event.get("userIdentity") or {}
    if identity.get("type") == "AssumedRole":
        issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
        return issuer.get("userName"), identity.get("accessKeyId", "")
    return identity.get("userName"), identity.get("accessKeyId", "")


class Pseudonyms:
    """Consistent stand-ins for values that identify the account or the answer."""

    def __init__(self, roles):
        self.map = {}
        role_part = "|".join(re.escape(r) for r in sorted(roles, key=len, reverse=True))
        self.patterns = [
            ("resource", re.compile(r"stratus-red-team[A-Za-z0-9_-]*")),
            ("role", re.compile(role_part)),
            ("key", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
            ("account", re.compile(r"(?<!\d)\d{12}(?!\d)")),
            ("ip", re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")),
        ]

    def name(self, kind, value):
        if (kind, value) not in self.map:
            number = sum(1 for k, _ in self.map if k == kind) + 1
            self.map[(kind, value)] = f"{kind}-{number}"
        return self.map[(kind, value)]

    def clean(self, value):
        if isinstance(value, dict):
            return {self.clean(k): self.clean(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.clean(item) for item in value]
        if isinstance(value, str):
            for kind, pattern in self.patterns:
                value = pattern.sub(lambda m, kind=kind: self.name(kind, m.group(0)), value)
        return value


def to_time(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def sessionize(events, roles, gap_minutes=15, max_minutes=60):
    """Group by role and access key; split on a long gap or a long session."""
    gap, longest = timedelta(minutes=gap_minutes), timedelta(minutes=max_minutes)
    open_sessions, sessions = {}, []
    for event in events:
        role, key = identity_of(event)
        if role not in roles or event["eventName"] in DROP_EVENTS:
            continue
        when = to_time(event["eventTime"])
        current = open_sessions.get((role, key))
        if current is None or when - current["end"] > gap or when - current["start"] > longest:
            digest = hashlib.sha256(f"{key}|{event['eventID']}".encode()).hexdigest()[:12]
            current = {"id": f"s-{digest}", "role": role, "start": when, "end": when, "events": []}
            open_sessions[(role, key)] = current
            sessions.append(current)
        current["end"] = when
        current["events"].append(event)
    return sessions


def cleaned(session_id, event, role, pseudonyms):
    source_ip = event.get("sourceIPAddress", "")
    if source_ip and not source_ip.endswith("amazonaws.com"):
        source_ip = pseudonyms.name("ip", source_ip)
    return {
        "session_id": session_id,
        "event_id": event["eventID"],
        "time": event["eventTime"],
        "source": event.get("eventSource"),
        "name": event["eventName"],
        "role": pseudonyms.name("role", role),
        "source_ip": source_ip,
        "region": event.get("awsRegion"),
        "error_code": event.get("errorCode"),
        "request": pseudonyms.clean(event.get("requestParameters")),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--out-dir", type=Path, default=Path("data"))
    parser.add_argument("--roles", nargs="+", default=DEFAULT_ROLES)
    parser.add_argument("--gap", type=float, default=15, help="minutes of silence that ends a session")
    args = parser.parse_args()

    events = read_events(args.folder)
    sessions = sessionize(events, set(args.roles), args.gap)
    if not sessions:
        raise SystemExit(f"Read {len(events)} events but none from roles {args.roles}")
    args.out_dir.mkdir(parents=True, exist_ok=True)
    pseudonyms = Pseudonyms(args.roles)

    with open(args.out_dir / "events.jsonl", "w", encoding="utf-8") as handle:
        for session in sessions:
            for event in session["events"]:
                handle.write(json.dumps(cleaned(session["id"], event, session["role"], pseudonyms)) + "\n")

    with open(args.out_dir / "sessions.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["session_id", "role_name", "start_utc", "end_utc", "event_count", "event_names"])
        for s in sessions:
            writer.writerow([s["id"], s["role"], s["start"].isoformat(), s["end"].isoformat(),
                             len(s["events"]), " > ".join(e["eventName"] for e in s["events"])])

    mapping = {f"{kind}:{value}": name for (kind, value), name in pseudonyms.map.items()}
    (args.out_dir / "pseudonym_map.json").write_text(json.dumps(mapping, indent=2), encoding="utf-8")

    print(f"{len(events)} events read, {len(sessions)} sessions")
    for s in sessions:
        print(s["id"], s["role"], s["start"].strftime("%d %H:%M:%S"), "to",
              s["end"].strftime("%H:%M:%S"), f"({len(s['events'])} events)")


if __name__ == "__main__":
    main()
