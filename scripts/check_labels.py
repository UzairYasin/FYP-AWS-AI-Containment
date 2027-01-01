"""S2-08: check the labels and print what a second reviewer needs to see."""
import argparse
import csv
from collections import Counter


def rows(path):
    with open(path, newline="", encoding="utf-8-sig") as handle:
        return list(csv.DictReader(handle))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--labels", default="docs/labels.csv")
    parser.add_argument("--sessions", default="data/sessions.csv")
    parser.add_argument("--run-log", default="docs/run-log.csv")
    args = parser.parse_args()
    labels, runs = rows(args.labels), rows(args.run_log)
    sessions = {s["session_id"]: s for s in rows(args.sessions)}
    problems = []

    per_run = Counter(l["run_id"] for l in labels if l["label"] in ("attack", "benign"))
    for run in runs:
        if per_run[run["run_id"]] != 1:
            problems.append(f"run {run['run_id']} ({run['scenario_id']}) has {per_run[run['run_id']]} labelled sessions")
    for label in labels:
        if label["session_id"] not in sessions:
            problems.append(f"{label['session_id']} is not in the sessions file; rerun make_labels.py")
        elif label["label"] == "REVIEW" or label["reason"].startswith("CHECK"):
            problems.append(f"{label['session_id']}: {label['reason']}")

    for label in labels:
        if label["label"] != "exclude" and label["session_id"] in sessions:
            print(f"{label['scenario_id'] or '?'} {label['label']}: {sessions[label['session_id']]['event_names']}")
    print("Totals:", dict(Counter(l["label"] for l in labels)))
    print("Problems:" if problems else "No problems found.")
    for problem in problems:
        print(" -", problem)
    raise SystemExit(1 if problems else 0)


if __name__ == "__main__":
    main()
