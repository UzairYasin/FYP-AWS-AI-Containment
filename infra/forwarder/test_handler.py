import hashlib
import hmac as hmac_mod
import json
import time
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

import handler

SAMPLE = {
    "detail-type": "AWS API Call via CloudTrail",
    "detail": {
        "eventID": "abc-123",
        "eventName": "CreateAccessKey",
        "eventSource": "iam.amazonaws.com",
        "eventTime": "2026-12-19T10:00:00Z",
        "userAgent": "stratus-red-team/1.0",
        "responseElements": {"accessKey": {"secretAccessKey": "SHOULD-NOT-LEAK"}},
        "userIdentity": {
            "type": "AssumedRole",
            "arn": "arn:aws:sts::123456789012:assumed-role/attacker/session",
            "sessionContext": {
                "sessionIssuer": {
                    "arn": "arn:aws:iam::123456789012:role/attacker"
                }
            },
        },
    },
}

_SECRET = "test-hmac-secret"


def _fake_load_secret(force: bool = False) -> str:
    return _SECRET


# ---------------------------------------------------------------------------
# Latency / build_record
# ---------------------------------------------------------------------------

def test_latency_is_received_minus_event_time():
    received = datetime(2026, 12, 19, 10, 2, 30, tzinfo=timezone.utc)
    record = handler.build_record(SAMPLE, received)
    assert record["latency_seconds"] == 150.0
    assert record["event_name"] == "CreateAccessKey"
    assert record["event_time_utc"].startswith("2026-12-19T10:00:00")


def test_missing_event_time_gives_none_latency():
    record = handler.build_record({"detail": {"eventName": "X"}}, datetime.now(timezone.utc))
    assert record["latency_seconds"] is None


def test_bad_event_time_does_not_crash():
    record = handler.build_record({"detail": {"eventTime": "garbage"}}, datetime.now(timezone.utc))
    assert record["event_time_utc"] is None


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

def test_redact_removes_secrets_recursively():
    cleaned = handler._redact(SAMPLE)
    assert "SHOULD-NOT-LEAK" not in json.dumps(cleaned)
    assert cleaned["detail"]["eventName"] == "CreateAccessKey"


# ---------------------------------------------------------------------------
# handler with no webhook configured
# ---------------------------------------------------------------------------

def test_handler_logs_only_when_no_webhook(monkeypatch, capsys):
    monkeypatch.delenv("WEBHOOK_URL", raising=False)
    result = handler.lambda_handler(SAMPLE, None)
    assert result == {"forwarded": False}
    line = json.loads(capsys.readouterr().out.strip())
    assert line["fyp_event"]["event_id"] == "abc-123"


# ---------------------------------------------------------------------------
# HMAC signature correctness
# ---------------------------------------------------------------------------

def test_sign_produces_correct_hmac():
    ts = 1700000000
    body = b'{"hello":"world"}'
    sig = handler._sign(_SECRET, ts, body)
    expected = hmac_mod.new(
        _SECRET.encode(),
        f"{ts}.".encode() + body,
        hashlib.sha256,
    ).hexdigest()
    assert sig == expected


def test_post_sends_hmac_headers(monkeypatch):
    """_post must send User-Agent, X-FYP-Timestamp and X-FYP-Signature v1=<hex>."""
    seen = {}

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(request, timeout):
        seen["ua"] = request.get_header("User-agent")
        seen["ts"] = request.get_header("X-fyp-timestamp")
        seen["sig"] = request.get_header("X-fyp-signature")
        seen["body"] = request.data
        return FakeResponse()

    monkeypatch.setattr(handler.urllib.request, "urlopen", fake_urlopen)

    body = b'{"test":1}'
    ts_before = int(time.time())
    handler._post("https://example.invalid/events", _SECRET, body)
    ts_after = int(time.time())

    assert seen["ua"] == "fyp-forwarder/1.0"
    ts_sent = int(seen["ts"])
    assert ts_before <= ts_sent <= ts_after

    expected_sig = "v1=" + handler._sign(_SECRET, ts_sent, body)
    assert seen["sig"] == expected_sig


def test_handler_posts_with_hmac_and_no_bearer(monkeypatch):
    """lambda_handler must not send an Authorization header."""
    monkeypatch.setenv("WEBHOOK_URL", "https://example.invalid/events")
    monkeypatch.setenv("HMAC_PARAM", "/fyp/webhook-hmac-secret")
    monkeypatch.delenv("IGNORED_PRINCIPAL_ARNS", raising=False)
    monkeypatch.setattr(handler, "_load_hmac_secret", _fake_load_secret)

    seen = {}

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(request, timeout):
        seen["auth"] = request.get_header("Authorization")
        seen["sig"] = request.get_header("X-fyp-signature")
        seen["body"] = request.data.decode()
        return FakeResponse()

    monkeypatch.setattr(handler.urllib.request, "urlopen", fake_urlopen)
    result = handler.lambda_handler(SAMPLE, None)

    assert result == {"forwarded": True}
    assert seen["auth"] is None, "Bearer token must not be sent"
    assert seen["sig"].startswith("v1=")
    assert "SHOULD-NOT-LEAK" not in seen["body"]


def test_post_body_shape(monkeypatch):
    """POST body must be {"forwarder_received_at": <iso>, "event": <redacted, no userAgent>}."""
    monkeypatch.setenv("WEBHOOK_URL", "https://example.invalid/events")
    monkeypatch.setenv("HMAC_PARAM", "/fyp/webhook-hmac-secret")
    monkeypatch.delenv("IGNORED_PRINCIPAL_ARNS", raising=False)
    monkeypatch.setattr(handler, "_load_hmac_secret", _fake_load_secret)

    seen = {}

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(request, timeout):
        seen["body"] = json.loads(request.data.decode())
        return FakeResponse()

    monkeypatch.setattr(handler.urllib.request, "urlopen", fake_urlopen)
    handler.lambda_handler(SAMPLE, None)

    body = seen["body"]
    # Top-level keys
    assert set(body.keys()) == {"forwarder_received_at", "event"}
    # Timestamp is an ISO 8601 string
    assert "T" in body["forwarder_received_at"]
    # Event is the cleaned CloudTrail event
    assert body["event"]["detail"]["eventName"] == "CreateAccessKey"
    assert "userAgent" not in body["event"].get("detail", {})
    assert "SHOULD-NOT-LEAK" not in json.dumps(body["event"])

def test_secret_reloaded_after_failed_post(monkeypatch):
    """On first POST failure, _load_hmac_secret(force=True) is called, then POST retried."""
    monkeypatch.setenv("WEBHOOK_URL", "https://example.invalid/events")
    monkeypatch.setenv("HMAC_PARAM", "/fyp/webhook-hmac-secret")
    monkeypatch.delenv("IGNORED_PRINCIPAL_ARNS", raising=False)

    load_calls = []

    def fake_load(force: bool = False) -> str:
        load_calls.append(force)
        return _SECRET

    monkeypatch.setattr(handler, "_load_hmac_secret", fake_load)

    post_calls = [0]

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fail_then_succeed(request, timeout):
        post_calls[0] += 1
        if post_calls[0] == 1:
            raise handler.urllib.error.URLError("transient")
        return FakeResponse()

    monkeypatch.setattr(handler.urllib.request, "urlopen", fail_then_succeed)
    result = handler.lambda_handler(SAMPLE, None)

    assert result == {"forwarded": True}
    assert post_calls[0] == 2
    # First load is normal; second must be force=True
    assert load_calls == [False, True]


def test_raises_after_reload_still_fails(monkeypatch):
    """If POST fails even after a secret reload, the exception propagates."""
    monkeypatch.setenv("WEBHOOK_URL", "https://example.invalid/events")
    monkeypatch.setenv("HMAC_PARAM", "/fyp/webhook-hmac-secret")
    monkeypatch.delenv("IGNORED_PRINCIPAL_ARNS", raising=False)
    monkeypatch.setattr(handler, "_load_hmac_secret", _fake_load_secret)

    def always_fail(request, timeout):
        raise handler.urllib.error.URLError("down")

    monkeypatch.setattr(handler.urllib.request, "urlopen", always_fail)
    with pytest.raises(handler.urllib.error.URLError):
        handler.lambda_handler(SAMPLE, None)


# ---------------------------------------------------------------------------
# SSM load helper
# ---------------------------------------------------------------------------

def test_load_hmac_secret_raises_without_param_name(monkeypatch):
    monkeypatch.delenv("HMAC_PARAM", raising=False)
    handler._hmac_secret = None  # clear cache
    with pytest.raises(RuntimeError, match="HMAC_PARAM"):
        handler._load_hmac_secret()


def test_load_hmac_secret_uses_cache(monkeypatch):
    """Second call must not hit SSM again when cache is warm."""
    handler._hmac_secret = "cached-value"
    # If boto3 were called it would fail (no mock), proving the cache is used.
    result = handler._load_hmac_secret(force=False)
    assert result == "cached-value"
    handler._hmac_secret = None  # restore


def test_load_hmac_secret_calls_ssm(monkeypatch):
    monkeypatch.setenv("HMAC_PARAM", "/fyp/webhook-hmac-secret")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    handler._hmac_secret = None

    fake_ssm = MagicMock()
    fake_ssm.get_parameter.return_value = {"Parameter": {"Value": "ssm-secret"}}

    fake_boto3 = MagicMock()
    fake_boto3.client.return_value = fake_ssm

    import sys
    monkeypatch.setitem(sys.modules, "boto3", fake_boto3)

    result = handler._load_hmac_secret(force=True)

    assert result == "ssm-secret"
    fake_boto3.client.assert_called_once_with("ssm", region_name="us-east-1")
    fake_ssm.get_parameter.assert_called_once_with(
        Name="/fyp/webhook-hmac-secret", WithDecryption=True
    )
    handler._hmac_secret = None  # restore


# ---------------------------------------------------------------------------
# userAgent removal
# ---------------------------------------------------------------------------

def test_user_agent_removed_before_post(monkeypatch):
    """userAgent must not appear in the payload sent to the webhook."""
    monkeypatch.setenv("WEBHOOK_URL", "https://example.invalid/events")
    monkeypatch.setenv("HMAC_PARAM", "/fyp/webhook-hmac-secret")
    monkeypatch.delenv("IGNORED_PRINCIPAL_ARNS", raising=False)
    monkeypatch.setattr(handler, "_load_hmac_secret", _fake_load_secret)
    seen = {}

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(request, timeout):
        seen["body"] = json.loads(request.data.decode())
        return FakeResponse()

    monkeypatch.setattr(handler.urllib.request, "urlopen", fake_urlopen)
    handler.lambda_handler(SAMPLE, None)
    assert "userAgent" not in seen["body"].get("detail", {})


def test_remove_user_agent_does_not_mutate_original():
    import copy
    original = copy.deepcopy(SAMPLE)
    handler._remove_user_agent(original)
    assert original["detail"]["userAgent"] == "stratus-red-team/1.0"


def test_remove_user_agent_no_detail():
    result = handler._remove_user_agent({"source": "aws.iam"})
    assert result == {"source": "aws.iam"}


# ---------------------------------------------------------------------------
# IGNORED_PRINCIPAL_ARNS
# ---------------------------------------------------------------------------

def test_ignored_principal_arn_skips_post(monkeypatch, capsys):
    monkeypatch.setenv("WEBHOOK_URL", "https://example.invalid/events")
    monkeypatch.setenv(
        "IGNORED_PRINCIPAL_ARNS",
        json.dumps(["arn:aws:sts::123456789012:assumed-role/attacker/session"]),
    )
    monkeypatch.setattr(handler, "_load_hmac_secret", _fake_load_secret)
    posted = []
    monkeypatch.setattr(handler.urllib.request, "urlopen", lambda r, timeout: posted.append(True))
    result = handler.lambda_handler(SAMPLE, None)
    assert result == {"forwarded": False, "ignored": True}
    assert posted == []
    assert "fyp_event" in capsys.readouterr().out


def test_ignored_session_issuer_arn_skips_post(monkeypatch):
    monkeypatch.setenv("WEBHOOK_URL", "https://example.invalid/events")
    monkeypatch.setenv(
        "IGNORED_PRINCIPAL_ARNS",
        json.dumps(["arn:aws:iam::123456789012:role/attacker"]),
    )
    monkeypatch.setattr(handler, "_load_hmac_secret", _fake_load_secret)
    posted = []
    monkeypatch.setattr(handler.urllib.request, "urlopen", lambda r, timeout: posted.append(True))
    result = handler.lambda_handler(SAMPLE, None)
    assert result["ignored"] is True
    assert posted == []


def test_non_ignored_principal_still_posts(monkeypatch):
    monkeypatch.setenv("WEBHOOK_URL", "https://example.invalid/events")
    monkeypatch.setenv(
        "IGNORED_PRINCIPAL_ARNS",
        json.dumps(["arn:aws:iam::999999999999:role/someone-else"]),
    )
    monkeypatch.setattr(handler, "_load_hmac_secret", _fake_load_secret)

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(handler.urllib.request, "urlopen", lambda r, timeout: FakeResponse())
    result = handler.lambda_handler(SAMPLE, None)
    assert result == {"forwarded": True}


def test_invalid_ignored_arns_env_treated_as_empty(monkeypatch):
    monkeypatch.setenv("WEBHOOK_URL", "https://example.invalid/events")
    monkeypatch.setenv("IGNORED_PRINCIPAL_ARNS", "not-valid-json")
    monkeypatch.setattr(handler, "_load_hmac_secret", _fake_load_secret)

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(handler.urllib.request, "urlopen", lambda r, timeout: FakeResponse())
    result = handler.lambda_handler(SAMPLE, None)
    assert result == {"forwarded": True}


def test_ignored_arns_empty_list_posts_normally(monkeypatch):
    monkeypatch.setenv("WEBHOOK_URL", "https://example.invalid/events")
    monkeypatch.setenv("IGNORED_PRINCIPAL_ARNS", "[]")
    monkeypatch.setattr(handler, "_load_hmac_secret", _fake_load_secret)

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(handler.urllib.request, "urlopen", lambda r, timeout: FakeResponse())
    result = handler.lambda_handler(SAMPLE, None)
    assert result == {"forwarded": True}
