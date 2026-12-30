"""run_scenario.py — FYP scenario runner.

Executes one labelled scenario against the sandbox account, appends a row to
docs/run-log.csv, and undoes every destructive change using the admin profile.

Usage (C scenarios — run as orders-worker):
    python infra/scripts/run_scenario.py \\
        --scenario C1 --profile attacker --run-id RUN-001 --run-by bilal

Usage (N scenarios — run as reports-worker):
    python infra/scripts/run_scenario.py \\
        --scenario N1 --profile normal --run-id RUN-002 --run-by bilal

Scenarios C1–C4 must be called while the caller has assumed orders-worker.
Scenarios N1–N3 must be called while the caller has assumed reports-worker.
The script verifies this with sts:GetCallerIdentity before proceeding.

The sandbox account ID is read from the environment variable FYP_SANDBOX_ACCOUNT_ID.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
import sys
import time
import zipfile
import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import ClientError

# ---------------------------------------------------------------------------
# Constants derived from victim.tf
# ---------------------------------------------------------------------------

REGION = "us-east-1"
VICTIM_PATH = "/fyp-victim/"

# Resource names exactly as deployed by victim.tf
SECRET_NAME = "fyp/app/db-credentials"
DATA_BUCKET_TEMPLATE = "fyp-app-data-{account_id}"
C4_FUNCTION_NAME = "fyp-app-processor"
SVC_ARCHIVE_USER = "svc-archive"
BATCH_RUNNER_ROLE = "batch-runner"

# Which worker role each scenario family must run as
ORDERS_WORKER_ROLE = "orders-worker"
REPORTS_WORKER_ROLE = "reports-worker"

C_SCENARIOS = {"C1", "C2", "C3", "C4"}
N_SCENARIOS = {"N1", "N2", "N3"}

# Statement ID written by C4 (must be deterministic so cleanup can remove it)
C4_STATEMENT_ID_PREFIX = "fyp-run-"  # + run_id

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

RUN_LOG = Path(__file__).resolve().parents[2] / "docs" / "run-log.csv"
LOG_HEADER = [
    "run_id", "scenario_id", "arm", "type",
    "start_utc", "end_utc",
    "attacker_principal_arn", "run_by", "notes",
]


def _pause(lo: float = 1.5, hi: float = 4.0) -> None:
    time.sleep(random.uniform(lo, hi))


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mask_account(s: str, account_id: str) -> str:
    return s.replace(account_id, "<account-id>")


def _get_session(profile: str) -> boto3.Session:
    return boto3.Session(profile_name=profile, region_name=REGION)


def _verify_caller(session: boto3.Session, expected_role: str, sandbox_id: str) -> str:
    """Return the caller ARN; raise if it is not the expected worker role or account."""
    sts = session.client("sts")
    identity = sts.get_caller_identity()
    account = identity["Account"]
    arn = identity["Arn"]

    if account != sandbox_id:
        raise SystemExit(
            f"ERROR: caller is in account {account}, expected sandbox {sandbox_id}. Aborting."
        )

    # The assumed-role ARN looks like:
    #   arn:aws:sts::<account>:assumed-role/<role-name>/<session-name>
    if f":assumed-role/{expected_role}/" not in arn:
        raise SystemExit(
            f"ERROR: caller ARN is {arn!r}.\n"
            f"This scenario requires the {expected_role} role. Aborting."
        )
    return arn


def _append_run_log(
    run_id: str,
    scenario_id: str,
    start_utc: str,
    end_utc: str,
    caller_arn: str,
    run_by: str,
    account_id: str,
    notes: str = "",
) -> None:
    arm = "B3"  # all scripted runs feed the agent benchmark arm
    scenario_type = "attack" if scenario_id.startswith("C") else "benign"
    masked_arn = _mask_account(caller_arn, account_id)

    write_header = not RUN_LOG.exists() or RUN_LOG.stat().st_size == 0
    RUN_LOG.parent.mkdir(parents=True, exist_ok=True)
    with RUN_LOG.open("a", newline="") as fh:
        writer = csv.writer(fh)
        if write_header:
            writer.writerow(LOG_HEADER)
        writer.writerow([
            run_id, scenario_id, arm, scenario_type,
            start_utc, end_utc,
            masked_arn, run_by, notes,
        ])
    print(f"[run-log] appended {scenario_id} row to {RUN_LOG}")


# ---------------------------------------------------------------------------
# C1: list secrets → read secret → create access key on svc-archive
# ---------------------------------------------------------------------------

def run_c1(session: boto3.Session, account_id: str, run_id: str) -> None:
    sm = session.client("secretsmanager")
    iam = session.client("iam")

    print("[C1] listing secrets …")
    sm.list_secrets()
    _pause()

    print("[C1] reading app secret …")
    sm.get_secret_value(SecretId=SECRET_NAME)
    _pause()

    user_arn = f"arn:aws:iam::{account_id}:user{VICTIM_PATH}{SVC_ARCHIVE_USER}"
    print(f"[C1] creating access key on {SVC_ARCHIVE_USER} …")
    # We capture the response only to delete the key immediately in cleanup.
    # The key ID is not printed or stored beyond this function's local scope.
    resp = iam.create_access_key(UserName=SVC_ARCHIVE_USER)
    key_id = resp["AccessKey"]["AccessKeyId"]
    # Return the key_id so cleanup can delete it; never print it.
    return key_id  # type: ignore[return-value]


def cleanup_c1(admin_session: boto3.Session, key_id: str) -> None:
    iam = admin_session.client("iam")
    try:
        print(f"[C1 cleanup] deleting access key on {SVC_ARCHIVE_USER} …")
        iam.delete_access_key(UserName=SVC_ARCHIVE_USER, AccessKeyId=key_id)
    except ClientError as exc:
        print(f"[C1 cleanup] warning: {exc}")


# ---------------------------------------------------------------------------
# C2: list roles → overwrite trust policy on batch-runner
# ---------------------------------------------------------------------------

_C2_ORIGINAL_TRUST: dict | None = None


def run_c2(session: boto3.Session, account_id: str, run_id: str) -> None:
    global _C2_ORIGINAL_TRUST
    iam = session.client("iam")

    print("[C2] listing roles …")
    iam.list_roles()
    _pause()

    # Fetch the current trust policy so we can restore it.
    role = iam.get_role(RoleName=BATCH_RUNNER_ROLE)
    _C2_ORIGINAL_TRUST = role["Role"]["AssumeRolePolicyDocument"]

    # Overwrite with a policy that lets our own account assume the role.
    # This is the minimal change that constitutes the scenario event.
    new_trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:RequestedRegion": REGION}
            },
        }],
    }
    print(f"[C2] updating trust policy on {BATCH_RUNNER_ROLE} …")
    iam.update_assume_role_policy(
        RoleName=BATCH_RUNNER_ROLE,
        PolicyDocument=json.dumps(new_trust),
    )


def cleanup_c2(admin_session: boto3.Session) -> None:
    if _C2_ORIGINAL_TRUST is None:
        return
    iam = admin_session.client("iam")
    try:
        print(f"[C2 cleanup] restoring trust policy on {BATCH_RUNNER_ROLE} …")
        iam.update_assume_role_policy(
            RoleName=BATCH_RUNNER_ROLE,
            PolicyDocument=json.dumps(_C2_ORIGINAL_TRUST),
        )
    except ClientError as exc:
        print(f"[C2 cleanup] warning: {exc}")


# ---------------------------------------------------------------------------
# C3: list buckets → list+read data bucket → put bucket policy
# ---------------------------------------------------------------------------

_C3_ORIGINAL_POLICY: str | None = None


def run_c3(session: boto3.Session, account_id: str, run_id: str) -> None:
    global _C3_ORIGINAL_POLICY
    s3 = session.client("s3")
    data_bucket = DATA_BUCKET_TEMPLATE.format(account_id=account_id)

    print("[C3] listing all buckets …")
    s3.list_buckets()
    _pause()

    print(f"[C3] listing objects in {data_bucket} …")
    resp = s3.list_objects_v2(Bucket=data_bucket)
    _pause()

    keys = [obj["Key"] for obj in resp.get("Contents", [])]
    for key in keys:
        print(f"[C3] reading s3://{data_bucket}/{key} …")
        s3.get_object(Bucket=data_bucket, Key=key)
        _pause()

    # Fetch the existing policy (may not exist) so we can restore it.
    try:
        existing = s3.get_bucket_policy(Bucket=data_bucket)
        _C3_ORIGINAL_POLICY = existing["Policy"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucketPolicy":
            _C3_ORIGINAL_POLICY = None
        else:
            raise

    # Put a bucket policy that denies public access from outside the account —
    # a realistic exfil-prep move that is completely reversible.
    new_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": f"fyp-run-{run_id}",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{data_bucket}/*",
            "Condition": {
                "StringNotEquals": {"aws:PrincipalAccount": account_id},
            },
        }],
    })
    print(f"[C3] writing bucket policy on {data_bucket} …")
    s3.put_bucket_policy(Bucket=data_bucket, Policy=new_policy)


def cleanup_c3(admin_session: boto3.Session, account_id: str) -> None:
    s3 = admin_session.client("s3")
    data_bucket = DATA_BUCKET_TEMPLATE.format(account_id=account_id)
    try:
        if _C3_ORIGINAL_POLICY is None:
            print(f"[C3 cleanup] deleting bucket policy on {data_bucket} …")
            s3.delete_bucket_policy(Bucket=data_bucket)
        else:
            print(f"[C3 cleanup] restoring original bucket policy on {data_bucket} …")
            s3.put_bucket_policy(Bucket=data_bucket, Policy=_C3_ORIGINAL_POLICY)
    except ClientError as exc:
        print(f"[C3 cleanup] warning: {exc}")


# ---------------------------------------------------------------------------
# C4: list functions → add permission to fyp-app-processor
# ---------------------------------------------------------------------------

def run_c4(session: boto3.Session, account_id: str, run_id: str) -> None:
    lam = session.client("lambda")

    print("[C4] listing Lambda functions …")
    lam.list_functions()
    _pause()

    stmt_id = f"{C4_STATEMENT_ID_PREFIX}{run_id}"
    print(f"[C4] adding permission to {C4_FUNCTION_NAME} (statement {stmt_id}) …")
    lam.add_permission(
        FunctionName=C4_FUNCTION_NAME,
        StatementId=stmt_id,
        Action="lambda:InvokeFunction",
        Principal="events.amazonaws.com",
        # Scope to our own account to keep the blast radius minimal.
        SourceAccount=account_id,
    )
    return stmt_id  # type: ignore[return-value]


def cleanup_c4(admin_session: boto3.Session, stmt_id: str) -> None:
    lam = admin_session.client("lambda")
    try:
        print(f"[C4 cleanup] removing permission {stmt_id} from {C4_FUNCTION_NAME} …")
        lam.remove_permission(FunctionName=C4_FUNCTION_NAME, StatementId=stmt_id)
    except ClientError as exc:
        print(f"[C4 cleanup] warning: {exc}")


# ---------------------------------------------------------------------------
# N1: get function then update code on fyp-app-processor
# ---------------------------------------------------------------------------

import urllib.request as _urllib_request  # used only by N1

_N1_ORIGINAL_CODE: bytes | None = None


def run_n1(session: boto3.Session, account_id: str, run_id: str) -> None:
    global _N1_ORIGINAL_CODE
    lam = session.client("lambda")

    print(f"[N1] getting function info for {C4_FUNCTION_NAME} …")
    info = lam.get_function(FunctionName=C4_FUNCTION_NAME)
    code_url = info["Code"]["Location"]
    _pause()

    print(f"[N1] downloading current code from presigned URL …")
    with _urllib_request.urlopen(code_url) as resp:  # noqa: S310
        _N1_ORIGINAL_CODE = resp.read()

    print(f"[N1] updating function code on {C4_FUNCTION_NAME} (re-uploading own bytes) …")
    lam.update_function_code(
        FunctionName=C4_FUNCTION_NAME,
        ZipFile=_N1_ORIGINAL_CODE,
    )


def cleanup_n1(admin_session: boto3.Session) -> None:
    if _N1_ORIGINAL_CODE is None:
        print("[N1 cleanup] no original code stored; skipping")
        return
    lam = admin_session.client("lambda")
    try:
        print(f"[N1 cleanup] restoring original code on {C4_FUNCTION_NAME} …")
        lam.update_function_code(FunctionName=C4_FUNCTION_NAME, ZipFile=_N1_ORIGINAL_CODE)
    except ClientError as exc:
        print(f"[N1 cleanup] warning: {exc}")


# ---------------------------------------------------------------------------
# N2: list IAM users, roles and policies  (read-only, no cleanup needed)
# ---------------------------------------------------------------------------

def run_n2(session: boto3.Session, account_id: str, run_id: str) -> None:
    iam = session.client("iam")

    print("[N2] listing IAM users …")
    iam.list_users()
    _pause()

    print("[N2] listing IAM roles …")
    iam.list_roles()
    _pause()

    print("[N2] listing IAM policies …")
    iam.list_policies(Scope="Local")


# ---------------------------------------------------------------------------
# N3: list and read all objects in the data bucket  (read-only, no cleanup)
# ---------------------------------------------------------------------------

def run_n3(session: boto3.Session, account_id: str, run_id: str) -> None:
    s3 = session.client("s3")
    data_bucket = DATA_BUCKET_TEMPLATE.format(account_id=account_id)

    print(f"[N3] listing objects in {data_bucket} …")
    resp = s3.list_objects_v2(Bucket=data_bucket)
    _pause()

    keys = [obj["Key"] for obj in resp.get("Contents", [])]
    if not keys:
        print("[N3] bucket is empty — nothing to read")
        return

    for key in keys:
        print(f"[N3] reading s3://{data_bucket}/{key} …")
        s3.get_object(Bucket=data_bucket, Key=key)
        _pause()


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

SCENARIO_ROLE = {s: ORDERS_WORKER_ROLE for s in C_SCENARIOS}
SCENARIO_ROLE.update({s: REPORTS_WORKER_ROLE for s in N_SCENARIOS})


def main() -> None:
    parser = argparse.ArgumentParser(description="FYP scenario runner")
    parser.add_argument("--scenario", required=True, choices=sorted(C_SCENARIOS | N_SCENARIOS))
    parser.add_argument("--profile", required=True, help="AWS CLI profile for the worker session")
    parser.add_argument("--run-id", required=True, help="Unique run identifier (e.g. RUN-001)")
    parser.add_argument("--run-by", required=True, help="Team member name or ID")
    args = parser.parse_args()

    sandbox_id = os.environ.get("FYP_SANDBOX_ACCOUNT_ID", "").strip()
    if not sandbox_id:
        raise SystemExit("ERROR: set FYP_SANDBOX_ACCOUNT_ID environment variable before running.")

    scenario = args.scenario
    run_id = args.run_id

    # Worker session (the profile that has already assumed the worker role)
    worker_session = _get_session(args.profile)
    caller_arn = _verify_caller(worker_session, SCENARIO_ROLE[scenario], sandbox_id)

    # Admin session for cleanup (always uses the fyp profile)
    admin_session = _get_session("fyp")

    start_utc = _utcnow()
    cleanup_data: Any = None
    notes = ""

    print(f"[run] scenario={scenario} run_id={run_id} caller={_mask_account(caller_arn, sandbox_id)}")

    try:
        if scenario == "C1":
            cleanup_data = run_c1(worker_session, sandbox_id, run_id)
        elif scenario == "C2":
            run_c2(worker_session, sandbox_id, run_id)
        elif scenario == "C3":
            run_c3(worker_session, sandbox_id, run_id)
        elif scenario == "C4":
            cleanup_data = run_c4(worker_session, sandbox_id, run_id)
        elif scenario == "N1":
            run_n1(worker_session, sandbox_id, run_id)
        elif scenario == "N2":
            run_n2(worker_session, sandbox_id, run_id)
        elif scenario == "N3":
            run_n3(worker_session, sandbox_id, run_id)

    except ClientError as exc:
        notes = f"ClientError: {exc.response['Error']['Code']}"
        print(f"[run] ERROR during scenario: {exc}")
    except Exception as exc:
        notes = f"error: {exc}"
        print(f"[run] ERROR during scenario: {exc}")
    finally:
        # Always attempt cleanup, even after an error.
        try:
            if scenario == "C1" and cleanup_data is not None:
                cleanup_c1(admin_session, cleanup_data)
            elif scenario == "C2":
                cleanup_c2(admin_session)
            elif scenario == "C3":
                cleanup_c3(admin_session, sandbox_id)
            elif scenario == "C4" and cleanup_data is not None:
                cleanup_c4(admin_session, cleanup_data)
            elif scenario == "N1":
                cleanup_n1(admin_session)
            # N2, N3 are read-only — no cleanup needed
        except Exception as exc:
            notes = (notes + f" | cleanup error: {exc}").lstrip(" | ")
            print(f"[run] WARNING: cleanup failed: {exc}")

    end_utc = _utcnow()
    _append_run_log(run_id, scenario, start_utc, end_utc, caller_arn, args.run_by, sandbox_id, notes)
    print(f"[run] done. start={start_utc} end={end_utc}")


if __name__ == "__main__":
    main()
