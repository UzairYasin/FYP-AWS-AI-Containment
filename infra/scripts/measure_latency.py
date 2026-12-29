#!/usr/bin/env python3
"""S1-5: measure CloudTrail -> EventBridge -> Lambda latency.

Reads the forwarder's log lines (CloudWatch, or a local file), appends new events
to docs/latency.csv, and prints summary statistics.

Examples:
  python infra/scripts/measure_latency.py --since-minutes 120
  python infra/scripts/measure_latency.py --from-file saved_lines.txt
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
import time
from pathlib import Path

FIELDS = [
    "event_id",
    "event_name",
    "event_source",
    "event_time_utc",
    "received_utc",
    "latency_seconds",
]
DEFAULT_LOG_GROUP = "/aws/lambda/fyp-forwarder"
DEFAULT_CSV = Path("docs/latency.csv")


def parse_log_line(message: str) -> dict | None:
    """Return the fyp_event record from one log message, or None."""
    start = message.find("{")
    if start == -1 or "fyp_event" not in message:
        return None
    try:
        record = json.loads(message[start:]).get("fyp_event")
    except json.JSONDecodeError:
        return None
    if not isinstance(record, dict) or record.get("latency_seconds") is None:
        return None
    return record


def read_existing_ids(path: Path) -> set[str]:
    if not path.exists():
        return set()
    with path.open(newline="", encoding="utf-8") as handle:
        return {row["event_id"] for row in csv.DictReader(handle)}


def append_rows(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    is_new = not path.exists() or path.stat().st_size == 0
    with path.open("a", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS, extrasaction="ignore")
        if is_new:
            writer.writeheader()
        writer.writerows(rows)


def summarize(latencies: list[float]) -> dict:
    if not latencies:
        return {"n": 0}
    ordered = sorted(latencies)
    p95_index = max(0, min(len(ordered) - 1, round(0.95 * len(ordered)) - 1))
    return {
        "n": len(ordered),
        "min": ordered[0],
        "median": statistics.median(ordered),
        "p95": ordered[p95_index],
        "max": ordered[-1],
    }


def messages_from_cloudwatch(log_group: str, since_minutes: int, profile: str | None, region: str):
    import boto3  # imported here so tests and --from-file need no AWS libraries

    session = boto3.Session(profile_name=profile, region_name=region)
    client = session.client("logs")
    start_ms = int((time.time() - since_minutes * 60) * 1000)
    paginator = client.get_paginator("filter_log_events")
    for page in paginator.paginate(
        logGroupName=log_group, startTime=start_ms, filterPattern='"fyp_event"'
    ):
        for item in page["events"]:
            yield item["message"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--log-group", default=DEFAULT_LOG_GROUP)
    parser.add_argument("--since-minutes", type=int, default=120)
    parser.add_argument("--profile", default="fyp-sandbox")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV)
    parser.add_argument("--from-file", type=Path, help="read saved log lines instead of CloudWatch")
    args = parser.parse_args(argv)

    if args.from_file:
        messages = args.from_file.read_text(encoding="utf-8").splitlines()
    else:
        messages = messages_from_cloudwatch(args.log_group, args.since_minutes, args.profile, args.region)

    seen = read_existing_ids(args.csv)
    new_rows = []
    for message in messages:
        record = parse_log_line(message)
        if record and record["event_id"] not in seen:
            seen.add(record["event_id"])
            new_rows.append(record)

    if new_rows:
        append_rows(args.csv, new_rows)
    print(f"added {len(new_rows)} new events to {args.csv}")

    all_latencies: list[float] = []
    if args.csv.exists():
        with args.csv.open(newline="", encoding="utf-8") as handle:
            all_latencies = [float(r["latency_seconds"]) for r in csv.DictReader(handle)]
    stats = summarize(all_latencies)
    if stats["n"] == 0:
        print("no events yet")
        return 0
    print(
        f"n={stats['n']}  min={stats['min']}s  median={stats['median']}s  "
        f"p95={stats['p95']}s  max={stats['max']}s"
    )
    if stats["n"] < 100:
        print(f"note: the plan asks for 100+ events; you have {stats['n']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
