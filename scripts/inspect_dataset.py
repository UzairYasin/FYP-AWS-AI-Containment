"""S2-04: summarise CloudTrail datasets into docs/datasets.md.

python scripts/inspect_dataset.py data/raw/public
Each folder directly under the given path is reported as one dataset.
"""
import argparse
import gzip
import json
from collections import Counter
from pathlib import Path

NEEDED = ("eventID", "eventTime", "eventName", "eventSource", "userIdentity")


def events_in(path):
    opener = gzip.open if path.name.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8-sig") as handle:
        if ".jsonl" in path.name:
            data = [json.loads(line) for line in handle if line.strip()]
        else:
            data = json.load(handle)
    if isinstance(data, dict):
        data = data.get("Records", [data])
    events = [item for item in data if isinstance(item, dict) and "eventName" in item]
    if data and not events:
        raise ValueError("no CloudTrail events")
    return events


def summarise(folder):
    names, identities, missing = Counter(), set(), Counter()
    count = errors = files = 0
    first = last = None
    failed = []
    for path in sorted(folder.rglob("*")):
        if ".git" in path.parts or not path.name.endswith((".json", ".json.gz", ".jsonl")):
            continue
        try:
            events = events_in(path)
        except (OSError, ValueError) as error:
            failed.append(f"{path.relative_to(folder)}: {type(error).__name__}")
            continue
        files += 1
        for event in events:
            count += 1
            names[event["eventName"]] += 1
            errors += bool(event.get("errorCode"))
            identity = event.get("userIdentity") or {}
            identities.add(identity.get("arn") or identity.get("principalId") or identity.get("type"))
            missing.update(field for field in NEEDED if field not in event)
            when = event.get("eventTime")
            if when:
                first = min(first or when, when)
                last = max(last or when, when)
    share = f"{errors / count:.1%}" if count else "n/a"
    lines = [
        f"## {folder.name}",
        f"- Files read: {files}",
        f"- Events: {count}",
        f"- Date range: {first} to {last}",
        f"- Distinct identities: {len(identities)}",
        f"- Events with an error: {share}",
        f"- Missing fields: {dict(missing) or 'none'}",
        f"- Files not parsed: {len(failed)}",
        *[f"    - {item}" for item in failed[:20]],
        "- Top event names: " + ", ".join(f"{n} ({c})" for n, c in names.most_common(20)),
        "- Source link, licence, download date, intended use: TODO",
        "",
    ]
    return lines


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--out", type=Path, default=Path("docs/datasets.md"))
    args = parser.parse_args()
    folders = sorted(p for p in args.folder.iterdir() if p.is_dir())
    if not folders:
        raise SystemExit("No dataset folders found")
    lines = ["# Public datasets", "", "No verified attack labels. Not used for scoring.", ""]
    for folder in folders:
        print("Reading", folder.name)
        lines += summarise(folder)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(lines), encoding="utf-8")
    print("Wrote", args.out)


if __name__ == "__main__":
    main()
