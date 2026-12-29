"""Forwarder Lambda (S1-3).

EventBridge -> this function -> (a) one JSON log line per event, used to measure
pipeline latency (S1-5), and (b) an optional POST to the FastAPI webhook.

Every field in the event is untrusted data. This code never interprets it.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

_REDACT_KEYS = {"secretaccesskey", "sessiontoken", "password"}

# Module-level cache for the HMAC secret fetched from SSM.
# None means "not yet loaded"; an empty string means the param was blank.
_hmac_secret: str | None = None


def _load_hmac_secret(force: bool = False) -> str:
    """Fetch the HMAC secret from SSM Parameter Store and cache it.

    Reads the parameter name from the HMAC_PARAM env var (set by Terraform).
    Raises RuntimeError if the env var is missing or the SSM call fails.
    Pass force=True to bypass the cache (used after a failed POST).
    """
    global _hmac_secret
    if _hmac_secret is not None and not force:
        return _hmac_secret

    param_name = os.environ.get("HMAC_PARAM", "")
    if not param_name:
        raise RuntimeError("HMAC_PARAM env var is not set")

    # Build a minimal SSM GetParameter request using the AWS SDK v4 signing
    # already baked into the Lambda execution environment via boto3/botocore.
    import boto3  # available in Lambda runtime; not in unit tests without moto

    ssm = boto3.client("ssm", region_name=os.environ.get("AWS_REGION", "us-east-1"))
    response = ssm.get_parameter(Name=param_name, WithDecryption=True)
    _hmac_secret = response["Parameter"]["Value"]
    return _hmac_secret


def _sign(secret: str, timestamp: int, body: bytes) -> str:
    """Return the hex HMAC-SHA256 signature of '<timestamp>.<body>'."""
    message = f"{timestamp}.".encode() + body
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def _redact(obj: Any) -> Any:
    """Defensive: never forward or log credential-looking values."""
    if isinstance(obj, dict):
        return {
            k: ("[REDACTED]" if k.lower() in _REDACT_KEYS else _redact(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    return obj


def _remove_user_agent(event: dict) -> dict:
    """Return a copy of event with detail.userAgent removed.

    userAgent can reveal the attack tool (e.g. Stratus Red Team). The agent
    must not see it. We remove it here, before the POST.
    """
    import copy

    cleaned = copy.deepcopy(event)
    detail = cleaned.get("detail")
    if isinstance(detail, dict):
        detail.pop("userAgent", None)
    return cleaned


def _get_principal_arns(event: dict) -> list[str]:
    """Return the ARNs we check against IGNORED_PRINCIPAL_ARNS.

    We check both the direct caller ARN and the session-issuer ARN so that
    assumed-role sessions issued to an ignored principal are also suppressed.
    """
    arns: list[str] = []
    identity = (event.get("detail") or {}).get("userIdentity") or {}

    arn = identity.get("arn")
    if arn:
        arns.append(arn)

    issuer_arn = (identity.get("sessionContext") or {}).get("sessionIssuer", {}).get("arn")
    if issuer_arn:
        arns.append(issuer_arn)

    return arns


def _is_ignored(event: dict, ignored_arns: list[str]) -> bool:
    """Return True when any principal ARN in the event matches an ignored ARN."""
    if not ignored_arns:
        return False
    event_arns = _get_principal_arns(event)
    ignored_set = set(ignored_arns)
    return bool(ignored_set.intersection(event_arns))


def _parse_cloudtrail_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def build_record(event: dict, received_at: datetime) -> dict:
    """Small, flat record used for latency measurement. All timestamps UTC ISO 8601."""
    detail = event.get("detail") or {}
    event_time = _parse_cloudtrail_time(detail.get("eventTime"))
    latency = None
    if event_time is not None:
        latency = round((received_at - event_time).total_seconds(), 3)
    return {
        "event_id": detail.get("eventID"),
        "event_name": detail.get("eventName"),
        "event_source": detail.get("eventSource"),
        "event_time_utc": event_time.isoformat() if event_time else None,
        "received_utc": received_at.isoformat(),
        "latency_seconds": latency,
    }


def _post(url: str, secret: str, body: bytes) -> None:
    """POST body to url, signed with HMAC-SHA256.

    Headers sent:
      User-Agent:      fyp-forwarder/1.0
      X-FYP-Timestamp: unix seconds (int)
      X-FYP-Signature: v1=<hex HMAC-SHA256 of "<timestamp>.<body bytes>">
    """
    ts = int(time.time())
    sig = _sign(secret, ts, body)
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "fyp-forwarder/1.0",
            "X-FYP-Timestamp": str(ts),
            "X-FYP-Signature": f"v1={sig}",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310
        logger.info("webhook responded %s", response.status)


def lambda_handler(event: dict, context: Any) -> dict:
    received_at = datetime.now(timezone.utc)
    record = build_record(event, received_at)

    # One raw JSON line: scripts/measure_latency.py looks for the "fyp_event" key.
    # Always logged, even for ignored principals, so latency tests work.
    print(json.dumps({"fyp_event": record}))

    url = os.environ.get("WEBHOOK_URL", "")
    if not url:
        return {"forwarded": False}

    # Load the ignore list from the environment (a JSON array of ARN strings).
    raw_ignored = os.environ.get("IGNORED_PRINCIPAL_ARNS", "[]")
    try:
        ignored_arns: list[str] = json.loads(raw_ignored)
    except json.JSONDecodeError:
        logger.warning("IGNORED_PRINCIPAL_ARNS is not valid JSON; treating as empty")
        ignored_arns = []

    if _is_ignored(event, ignored_arns):
        logger.info("skipping POST: principal is in IGNORED_PRINCIPAL_ARNS")
        return {"forwarded": False, "ignored": True}

    # Remove userAgent before forwarding: it can name the attack tool.
    clean_event = _remove_user_agent(_redact(event))
    body = json.dumps({
        "forwarder_received_at": received_at.isoformat(),
        "event": clean_event,
    }).encode("utf-8")

    # Load the HMAC secret; on failure, reload it once and retry.
    try:
        secret = _load_hmac_secret()
        _post(url, secret, body)
    except (urllib.error.URLError, TimeoutError) as exc:
        logger.warning("POST failed (%s); reloading HMAC secret and retrying", exc)
        try:
            secret = _load_hmac_secret(force=True)
            _post(url, secret, body)
        except (urllib.error.URLError, TimeoutError) as exc2:
            logger.error("webhook failed after secret reload: %s", exc2)
            raise
    return {"forwarded": True}
