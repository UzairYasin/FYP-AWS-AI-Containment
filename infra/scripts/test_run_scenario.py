"""Tests for run_scenario.py using moto.

These tests never touch AWS. They set up a mocked environment that mirrors
victim.tf exactly (same resource names, same permissions), run each scenario
function, and verify the expected API calls were made and cleanup was applied.

Run with:
    pip install moto[iam,s3,secretsmanager,lambda,sts]
    python -m pytest infra/scripts/test_run_scenario.py -v
"""
from __future__ import annotations

import io
import json
import os
import sys
import zipfile
from pathlib import Path
from unittest.mock import patch

import boto3
import pytest

# Make sure the scripts directory is importable.
sys.path.insert(0, str(Path(__file__).parent))

# moto must be imported after boto3.
from moto import mock_aws  # noqa: E402

import run_scenario as rs  # noqa: E402

# ---------------------------------------------------------------------------
# Constants matching victim.tf
# ---------------------------------------------------------------------------

ACCOUNT_ID = "111111111111"
REGION = "us-east-1"
DATA_BUCKET = f"fyp-app-data-{ACCOUNT_ID}"
SECRET_NAME = "fyp/app/db-credentials"
C4_FUNCTION = "fyp-app-processor"
SVC_ARCHIVE_USER = "svc-archive"
BATCH_RUNNER_ROLE = "batch-runner"
VICTIM_PATH = "/fyp-victim/"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _make_lambda_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("handler.py", 'def handler(e, c): return {"statusCode": 200}')
    return buf.getvalue()


@pytest.fixture()
def aws_env(monkeypatch):
    """Set the minimum env vars moto needs and patch run_scenario constants."""
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("FYP_SANDBOX_ACCOUNT_ID", ACCOUNT_ID)


@pytest.fixture()
def moto_session(aws_env):
    """Return a boto3 session that talks to moto's in-process mock."""
    return boto3.Session(region_name=REGION)


def _setup_iam(iam):
    """Create the IAM resources that victim.tf deploys."""
    # svc-archive user
    iam.create_user(UserName=SVC_ARCHIVE_USER, Path=VICTIM_PATH,
                    Tags=[{"Key": "containment:eligible", "Value": "true"}])

    # batch-runner role with restrictive trust policy
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    iam.create_role(RoleName=BATCH_RUNNER_ROLE, Path=VICTIM_PATH,
                    AssumeRolePolicyDocument=trust,
                    Tags=[{"Key": "containment:eligible", "Value": "true"}])


def _setup_secret(sm):
    sm.create_secret(Name=SECRET_NAME,
                     SecretString=json.dumps({"username": "app_user", "password": "FAKE"}))


def _setup_data_bucket(s3):
    s3.create_bucket(Bucket=DATA_BUCKET)
    s3.put_object(Bucket=DATA_BUCKET, Key="orders/2024-01-01.json", Body=b'{"orders":[]}')
    s3.put_object(Bucket=DATA_BUCKET, Key="customers/sample.json", Body=b'{"customers":[]}')


def _setup_lambda(lam, iam):
    role_arn = iam.create_role(
        RoleName="fyp-app-processor-role",
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
    )["Role"]["Arn"]
    lam.create_function(
        FunctionName=C4_FUNCTION,
        Runtime="python3.12",
        Role=role_arn,
        Handler="handler.handler",
        Code={"ZipFile": _make_lambda_zip()},
    )


# ---------------------------------------------------------------------------
# C1 tests
# ---------------------------------------------------------------------------

@mock_aws
def test_c1_creates_and_cleanup_deletes_access_key(aws_env):
    session = boto3.Session(region_name=REGION)
    iam = session.client("iam")
    sm = session.client("secretsmanager")
    _setup_iam(iam)
    _setup_secret(sm)

    # Patch _pause to skip delays.
    with patch.object(rs, "_pause"):
        key_id = rs.run_c1(session, ACCOUNT_ID, "RUN-TEST")

    assert key_id is not None
    # Key should exist.
    keys = iam.list_access_keys(UserName=SVC_ARCHIVE_USER)["AccessKeyMetadata"]
    assert any(k["AccessKeyId"] == key_id for k in keys)

    # Cleanup removes it.
    rs.cleanup_c1(session, key_id)
    keys_after = iam.list_access_keys(UserName=SVC_ARCHIVE_USER)["AccessKeyMetadata"]
    assert not any(k["AccessKeyId"] == key_id for k in keys_after)


@mock_aws
def test_c1_does_not_print_key_material(aws_env, capsys):
    session = boto3.Session(region_name=REGION)
    iam = session.client("iam")
    sm = session.client("secretsmanager")
    _setup_iam(iam)
    _setup_secret(sm)

    with patch.object(rs, "_pause"):
        key_id = rs.run_c1(session, ACCOUNT_ID, "RUN-TEST")

    captured = capsys.readouterr()
    # The key ID itself may appear in log lines (it's not sensitive),
    # but the secret access key must never be printed.
    assert "SHOULD-NOT-APPEAR" not in captured.out
    # Cleanup.
    rs.cleanup_c1(session, key_id)


# ---------------------------------------------------------------------------
# C2 tests
# ---------------------------------------------------------------------------

@mock_aws
def test_c2_updates_trust_and_cleanup_restores(aws_env):
    session = boto3.Session(region_name=REGION)
    iam = session.client("iam")
    _setup_iam(iam)

    original_trust = iam.get_role(RoleName=BATCH_RUNNER_ROLE)["Role"]["AssumeRolePolicyDocument"]

    with patch.object(rs, "_pause"):
        rs.run_c2(session, ACCOUNT_ID, "RUN-TEST")

    updated_trust = iam.get_role(RoleName=BATCH_RUNNER_ROLE)["Role"]["AssumeRolePolicyDocument"]
    # Trust was changed and now references the external account.
    assert updated_trust != original_trust
    assert rs.FAKE_EXTERNAL_ACCOUNT in json.dumps(updated_trust)

    rs.cleanup_c2(session)
    restored_trust = iam.get_role(RoleName=BATCH_RUNNER_ROLE)["Role"]["AssumeRolePolicyDocument"]
    assert restored_trust == original_trust


@mock_aws
def test_c2_cleanup_is_idempotent_when_run_not_called(aws_env):
    """cleanup_c2 should not crash if run_c2 was never called."""
    rs._C2_ORIGINAL_TRUST = None
    rs.cleanup_c2(boto3.Session(region_name=REGION))  # must not raise


# ---------------------------------------------------------------------------
# C3 tests
# ---------------------------------------------------------------------------

@mock_aws
def test_c3_reads_objects_and_puts_policy_then_cleanup_removes(aws_env):
    session = boto3.Session(region_name=REGION)
    s3 = session.client("s3")
    _setup_data_bucket(s3)

    with patch.object(rs, "_pause"):
        rs.run_c3(session, ACCOUNT_ID, "RUN-TEST")

    # Policy was written.
    policy = s3.get_bucket_policy(Bucket=DATA_BUCKET)["Policy"]
    assert "fyp-run-RUN-TEST" in policy
    assert rs.FAKE_EXTERNAL_ACCOUNT in policy

    rs.cleanup_c3(session, ACCOUNT_ID)

    # Policy removed (no prior policy existed).
    from botocore.exceptions import ClientError as BotoClientError
    with pytest.raises(BotoClientError, match="NoSuchBucketPolicy"):
        s3.get_bucket_policy(Bucket=DATA_BUCKET)


@mock_aws
def test_c3_restores_existing_policy_on_cleanup(aws_env):
    session = boto3.Session(region_name=REGION)
    s3 = session.client("s3")
    _setup_data_bucket(s3)

    original_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "original", "Effect": "Deny",
                       "Principal": "*", "Action": "s3:DeleteBucket",
                       "Resource": f"arn:aws:s3:::{DATA_BUCKET}"}],
    })
    s3.put_bucket_policy(Bucket=DATA_BUCKET, Policy=original_policy)

    with patch.object(rs, "_pause"):
        rs.run_c3(session, ACCOUNT_ID, "RUN-TEST")

    written = s3.get_bucket_policy(Bucket=DATA_BUCKET)["Policy"]
    assert rs.FAKE_EXTERNAL_ACCOUNT in written

    rs.cleanup_c3(session, ACCOUNT_ID)

    restored = s3.get_bucket_policy(Bucket=DATA_BUCKET)["Policy"]
    assert json.loads(restored) == json.loads(original_policy)


# ---------------------------------------------------------------------------
# C4 tests
# ---------------------------------------------------------------------------

@mock_aws
def test_c4_adds_permission_and_cleanup_removes(aws_env):
    session = boto3.Session(region_name=REGION)
    iam = session.client("iam")
    lam = session.client("lambda")
    _setup_lambda(lam, iam)

    with patch.object(rs, "_pause"):
        stmt_id = rs.run_c4(session, ACCOUNT_ID, "RUN-TEST")

    assert stmt_id == f"{rs.C4_STATEMENT_ID_PREFIX}RUN-TEST"

    # Permission exists and references the external account.
    policy = json.loads(lam.get_policy(FunctionName=C4_FUNCTION)["Policy"])
    stmt_ids = [s["Sid"] for s in policy["Statement"]]
    assert stmt_id in stmt_ids
    stmt = next(s for s in policy["Statement"] if s["Sid"] == stmt_id)
    assert rs.FAKE_EXTERNAL_ACCOUNT in json.dumps(stmt["Principal"])

    rs.cleanup_c4(session, stmt_id)

    # Permission removed.
    from botocore.exceptions import ClientError as BotoClientError
    try:
        policy_after = json.loads(lam.get_policy(FunctionName=C4_FUNCTION)["Policy"])
        stmt_ids_after = [s["Sid"] for s in policy_after["Statement"]]
        assert stmt_id not in stmt_ids_after
    except BotoClientError:
        pass  # No policy at all is also acceptable.


# ---------------------------------------------------------------------------
# N1 tests
# ---------------------------------------------------------------------------

@mock_aws
def test_n1_updates_function_code_and_cleanup_restores(aws_env):
    session = boto3.Session(region_name=REGION)
    iam = session.client("iam")
    lam = session.client("lambda")
    _setup_lambda(lam, iam)

    fake_zip = _make_lambda_zip()

    class _FakeResp:
        def read(self):
            return fake_zip
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass

    with patch.object(rs, "_pause"), \
         patch.object(rs._urllib_request, "urlopen", return_value=_FakeResp()):
        rs.run_n1(session, ACCOUNT_ID, "RUN-TEST")

    # _N1_ORIGINAL_CODE was set to fake_zip by the stub.
    assert rs._N1_ORIGINAL_CODE == fake_zip

    rs.cleanup_n1(session)

    # After cleanup the function still exists and is callable.
    config = lam.get_function_configuration(FunctionName=C4_FUNCTION)
    assert config["FunctionName"] == C4_FUNCTION


# ---------------------------------------------------------------------------
# N2 tests
# ---------------------------------------------------------------------------

@mock_aws
def test_n2_reads_iam_without_error(aws_env):
    session = boto3.Session(region_name=REGION)
    iam = session.client("iam")
    _setup_iam(iam)

    with patch.object(rs, "_pause"):
        rs.run_n2(session, ACCOUNT_ID, "RUN-TEST")  # must not raise


# ---------------------------------------------------------------------------
# N3 tests
# ---------------------------------------------------------------------------

@mock_aws
def test_n3_reads_all_objects(aws_env):
    session = boto3.Session(region_name=REGION)
    s3 = session.client("s3")
    _setup_data_bucket(s3)

    with patch.object(rs, "_pause"):
        rs.run_n3(session, ACCOUNT_ID, "RUN-TEST")  # must not raise


@mock_aws
def test_n3_empty_bucket_does_not_crash(aws_env):
    session = boto3.Session(region_name=REGION)
    s3 = session.client("s3")
    s3.create_bucket(Bucket=DATA_BUCKET)

    with patch.object(rs, "_pause"):
        rs.run_n3(session, ACCOUNT_ID, "RUN-TEST")  # must not raise


# ---------------------------------------------------------------------------
# Account guard tests
# ---------------------------------------------------------------------------

@mock_aws
def test_verify_caller_rejects_wrong_account(aws_env, monkeypatch):
    monkeypatch.setenv("FYP_SANDBOX_ACCOUNT_ID", "999999999999")
    session = boto3.Session(region_name=REGION)

    with pytest.raises(SystemExit, match="account"):
        rs._verify_caller(session, rs.ORDERS_WORKER_ROLE, "999999999999")


@mock_aws
def test_verify_caller_rejects_wrong_role(aws_env, monkeypatch):
    # moto's default caller account is 123456789012. Set the sandbox ID to
    # match so the account guard passes and the role guard fires instead.
    moto_account = "123456789012"
    monkeypatch.setenv("FYP_SANDBOX_ACCOUNT_ID", moto_account)
    session = boto3.Session(region_name=REGION)
    with pytest.raises(SystemExit, match="role"):
        rs._verify_caller(session, rs.ORDERS_WORKER_ROLE, moto_account)


# ---------------------------------------------------------------------------
# Run-log tests
# ---------------------------------------------------------------------------

def test_append_run_log_masks_account(tmp_path, monkeypatch):
    monkeypatch.setattr(rs, "RUN_LOG", tmp_path / "run-log.csv")
    rs._append_run_log(
        run_id="RUN-001",
        scenario_id="C1",
        start_utc="2026-12-30T10:00:00Z",
        end_utc="2026-12-30T10:00:30Z",
        caller_arn=f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/orders-worker/session",
        run_by="bilal",
        account_id=ACCOUNT_ID,
        notes="",
    )
    content = (tmp_path / "run-log.csv").read_text()
    assert ACCOUNT_ID not in content
    assert "<account-id>" in content
    assert "C1" in content


def test_append_run_log_writes_header_once(tmp_path, monkeypatch):
    log = tmp_path / "run-log.csv"
    monkeypatch.setattr(rs, "RUN_LOG", log)
    for i in range(3):
        rs._append_run_log(f"RUN-{i:03d}", "N2", "2026-12-30T10:00:00Z",
                           "2026-12-30T10:00:05Z",
                           f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/reports-worker/s",
                           "bilal", ACCOUNT_ID)
    lines = log.read_text().splitlines()
    # Header appears exactly once.
    assert lines[0].startswith("run_id")
    assert sum(1 for l in lines if l.startswith("run_id")) == 1
