"""Read-only checks before committing Session 2.

Run from anywhere inside the FYP repo:
    python check_session2.py            (looks at today and yesterday, UTC)
    python check_session2.py --days 4

1. Finds S3 data events by the two worker roles in the trail's S3 log files and
   measures delivery lag (log file's S3 LastModified minus eventTime).
2. Looks for the AWS account ID, access keys and Terraform state/plan files in
   everything git would commit, and in git history.

It changes nothing in AWS or in the repo, and never prints the account ID.
Exit code: 0 = both pass, 1 = a check failed, 2 = could not run.
"""
import argparse
import gzip
import json
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

WORKERS = ("orders-worker", "reports-worker")
KEY_RE = re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
RISKY_RE = re.compile(r"(\.tfstate(\..*)?|\.tfplan|(^|/)tfplan|(^|/)\.env)$")


def run(cmd):
    exe = shutil.which(cmd[0])
    if not exe:
        print(f"ERROR: '{cmd[0]}' is not on PATH")
        raise SystemExit(2)
    r = subprocess.run([exe, *cmd[1:]], capture_output=True)
    if r.returncode:
        err = r.stderr.decode(errors="replace").strip()
        print(f"ERROR from {' '.join(cmd[:3])}: " + re.sub(r"\d{12}", "<account-id>", err))
        raise SystemExit(2)
    return r.stdout


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def check_events(args, account):
    aws = ["--profile", args.profile, "--region", args.region]
    js = ["--output", "json"]
    trails = json.loads(run(["aws", "cloudtrail", "describe-trails", *aws, *js]))["trailList"]
    if not trails:
        print("FAIL  no trail found in this region")
        return False
    today = datetime.now(timezone.utc).date()
    rows, files, any_data = [], 0, 0
    for t in trails:
        pre = (t["S3KeyPrefix"].strip("/") + "/") if t.get("S3KeyPrefix") else ""
        for back in range(args.days):
            day = (today - timedelta(days=back)).strftime("%Y/%m/%d")
            prefix = f"{pre}AWSLogs/{account}/CloudTrail/{args.region}/{day}/"
            out = run(["aws", "s3api", "list-objects-v2", "--bucket", t["S3BucketName"],
                       "--prefix", prefix, *aws, *js])
            listing = json.loads(out or b"{}").get("Contents") or []
            if not listing:
                continue
            # Raw logs contain the account ID, so they go to a temp folder, not the repo.
            with tempfile.TemporaryDirectory() as tmp:
                run(["aws", "s3", "cp", f"s3://{t['S3BucketName']}/{prefix}", tmp,
                     "--recursive", "--only-show-errors", *aws])
                for o in listing:
                    p = Path(tmp) / o["Key"][len(prefix):]
                    if not p.name.endswith(".json.gz") or not p.exists():
                        continue
                    files += 1
                    for e in json.loads(gzip.decompress(p.read_bytes())).get("Records", []):
                        if e.get("eventCategory") != "Data" or e.get("eventSource") != "s3.amazonaws.com":
                            continue
                        any_data += 1
                        issuer = ((e.get("userIdentity") or {}).get("sessionContext") or {}).get("sessionIssuer") or {}
                        if issuer.get("userName") in WORKERS:
                            lag = (ts(o["LastModified"]) - ts(e["eventTime"])).total_seconds()
                            rows.append((e["eventTime"], issuer["userName"], e["eventName"],
                                         e.get("errorCode", "ok"), lag))
    print(f"      {files} log files read, {any_data} S3 data events, {len(rows)} by the worker roles")
    if not rows:
        print("FAIL  no S3 data events by the worker roles. If you made the GetObject call in the")
        print("      last 15 minutes, wait and rerun; if it was earlier, try a larger --days.")
        return False
    for r in sorted(rows)[-10:]:
        print(f"      {r[0]}  {r[1]:<15} {r[2]:<14} {r[3]:<13} lag {r[4]:.0f} s")
    lags = [r[4] for r in rows]
    print(f"PASS  delivery lag to S3: n={len(lags)}, median {statistics.median(lags):.0f} s, max {max(lags):.0f} s")
    return True


def check_repo(account):
    root = Path(run(["git", "rev-parse", "--show-toplevel"]).decode().strip())
    names = run(["git", "-C", str(root), "ls-files", "-co", "--exclude-standard", "-z"]).decode().split("\0")
    ok = True
    for n in sorted(set(filter(None, names))):
        if RISKY_RE.search(n):
            print(f"FAIL  {n}: should be git-ignored, not committed")
            ok = False
        p = root / n
        if not p.is_file():
            continue
        for i, line in enumerate(p.read_bytes().split(b"\n"), 1):
            if account.encode() in line:
                print(f"FAIL  {n}:{i}: contains the account ID")
                ok = False
            if KEY_RE.search(line):
                print(f"FAIL  {n}:{i}: contains something shaped like an AWS access key")
                ok = False
    old = run(["git", "-C", str(root), "log", "--all", "--format=%h %s", "-S", account]).decode().strip()
    if old:
        print("FAIL  the account ID was added or removed in these existing commits:")
        for line in old.splitlines():
            print("      " + line.replace(account, "<account-id>"))
        ok = False
    if ok:
        print("PASS  no account ID, access keys or state/plan files in committable files or history")
    return ok


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--profile", default="fyp")
    a.add_argument("--region", default="us-east-1")
    a.add_argument("--days", type=int, default=2)
    args = a.parse_args()
    account = json.loads(run(["aws", "sts", "get-caller-identity", "--profile", args.profile,
                              "--output", "json"]))["Account"]
    print("[1/2] S3 data events in the trail's log files")
    ev = check_events(args, account)
    print("[2/2] Repo safety")
    repo = check_repo(account)
    return 0 if ev and repo else 1


if __name__ == "__main__":
    raise SystemExit(main())
