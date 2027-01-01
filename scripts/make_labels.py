"""Label sessions from the run log (S2-08). Never reads agent verdicts.

python scripts/make_labels.py --sessions data/sessions.csv
sessions CSV columns: session_id, role_name, start_utc, end_utc
"""
import argparse
import csv
import re
import sys
from datetime import datetime, timedelta, timezone


def parse_time(value):
    text = value.strip().replace("Z", "+00:00")
    # PowerShell writes 7 decimal places; Python accepts at most 6
    text = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), text)
    parsed = datetime.fromisoformat(text)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def role_of(value):
    """Role name from a role ARN, assumed-role ARN or plain name."""
    if ":assumed-role/" in value:
        return value.split(":assumed-role/")[1].split("/")[0]
    return value.strip().rstrip("/").split("/")[-1]


def label_of(scenario_id):
    first = scenario_id.strip().upper()[:1]
    if first in ("S", "C"):
        return "attack"
    if first == "N":
        return "benign"
    sys.exit(f"Unknown scenario id: {scenario_id}")


def read_rows(path, needed):
    with open(path, newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        sys.exit(f"{path} is empty")
    missing = needed - set(rows[0])
    if missing:
        sys.exit(f"{path} is missing columns: {', '.join(sorted(missing))}")
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sessions", required=True)
    parser.add_argument("--run-log", default="docs/run-log.csv")
    parser.add_argument("--out", default="docs/labels.csv")
    parser.add_argument("--pad", type=int, default=5, help="seconds added around each run")
    parser.add_argument("--clock-offset", type=float, default=0,
                        help="seconds to add to run log times when the laptop clock was slow")
    args = parser.parse_args()

    runs = read_rows(args.run_log, {"run_id", "scenario_id", "start_utc", "end_utc", "attacker_principal_arn"})
    sessions = read_rows(args.sessions, {"session_id", "role_name", "start_utc", "end_utc"})
    pad = timedelta(seconds=args.pad)
    offset = timedelta(seconds=args.clock_offset)
    for run in runs:
        run["start"] = parse_time(run["start_utc"]) + offset
        run["end"] = parse_time(run["end_utc"]) + offset
    found = {run["run_id"]: 0 for run in runs}
    output = []

    for session in sessions:
        start, end = parse_time(session["start_utc"]), parse_time(session["end_utc"])
        matches = [
            run for run in runs
            if role_of(run["attacker_principal_arn"]) == role_of(session["role_name"])
            and start <= run["end"] + pad
            and end >= run["start"] - pad
        ]
        row = {"session_id": session["session_id"], "run_id": "", "scenario_id": "",
               "label": "exclude", "reason": "no matching run"}
        for run in matches:
            found[run["run_id"]] += 1
        if len(matches) > 1:
            row["label"] = "REVIEW"
            row["run_id"] = ";".join(run["run_id"] for run in matches)
            row["reason"] = "session covers more than one run"
        elif matches:
            run = matches[0]
            inside = (start >= run["start"] - pad
                      and end <= run["end"] + pad)
            row.update(run_id=run["run_id"], scenario_id=run["scenario_id"],
                       label=label_of(run["scenario_id"]),
                       reason="inside run window" if inside else "CHECK: extends beyond run window")
        output.append(row)

    with open(args.out, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["session_id", "run_id", "scenario_id", "label", "reason"])
        writer.writeheader()
        writer.writerows(output)

    for label in ("attack", "benign", "exclude", "REVIEW"):
        print(f"{label}: {sum(row['label'] == label for row in output)}")
    for run in runs:
        count = found[run["run_id"]]
        if count != 1:
            print(f"WARNING: run {run['run_id']} ({run['scenario_id']}) matched {count} sessions")


if __name__ == "__main__":
    main()
