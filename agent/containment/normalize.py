"""Turn recorded CloudTrail events into typed, neutral, ordered events.

Every field is untrusted data. This code never interprets field contents; it only
drops user agents and replaces names that would reveal the attack tool.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict

UtcDatetime = Annotated[AwareDatetime, AfterValidator(lambda t: t.astimezone(timezone.utc))]


class Event(BaseModel):
    """The only view of a CloudTrail event that the agent may see."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str
    time: UtcDatetime
    source: str
    name: str
    identity: str
    session_issuer: str | None
    source_ip: str | None
    region: str
    error_code: str | None
    request_parameters: dict[str, Any] | None


def event_order(event: Event) -> tuple[datetime, str]:
    """CloudTrail times have 1 s resolution, so event_id breaks ties deterministically."""
    return event.time, event.event_id


class Pseudonymizer:
    """Replaces attack-tool and test names with neutral ones, wherever they appear.

    A pseudonym is a hash of the name, so it is the same in every file and every run.
    `mapping` (pseudonym -> original) is for scoring and enforcement code only. Never
    put it in agent input.
    """

    # No "." in the name part: "<bucket>.s3.amazonaws.com" must map like "<bucket>".
    _BUILT_IN = r"(?P<built_in>(?:stratus[-_ ]?red[-_ ]?team|fyp-test-)[\w-]*)"
    _USER_AGENT_KEY = re.compile(r"user[-_ ]?agent", re.IGNORECASE)
    # Secrets Manager appends "-" and 6 random characters to the name in ARNs.
    _SECRET_ARN_SUFFIX = re.compile(r"-[A-Za-z0-9]{6}$")

    def __init__(self, test_names: Iterable[str]) -> None:
        """test_names: names of our test roles, users, etc. (names, not ARNs).

        `stratus-red-team-*` and `fyp-test-*` are always covered. List benign test
        identities too: if only attackers get pseudonyms, the pseudonym is the label.
        """
        pattern = self._BUILT_IN
        names = sorted({n for n in test_names if n}, key=len, reverse=True)
        if names:
            # Whole names only. The left side may also be a URL escape such as %2F.
            pattern += (
                r"|(?:(?<![A-Za-z0-9])|(?<=%[0-9A-Fa-f]{2}))(?:"
                + "|".join(map(re.escape, names))
                + r")(?![A-Za-z0-9])"
            )
        self._pattern = re.compile(pattern, re.IGNORECASE)
        self.mapping: dict[str, str] = {}

    def _replace(self, match: re.Match[str]) -> str:
        name, suffix = match.group(), ""
        # Only the built-in wildcard can swallow the suffix; listed names match exactly.
        if match["built_in"] and match.string.endswith(":secret:", 0, match.start()):
            if found := self._SECRET_ARN_SUFFIX.search(name):
                name, suffix = name[: found.start()], found.group()
        pseudonym = "res-" + hashlib.sha256(name.encode()).hexdigest()[:10]
        if self.mapping.setdefault(pseudonym, name) != name:
            raise ValueError(f"pseudonym collision on {pseudonym}")
        return pseudonym + suffix

    def clean(self, value: Any) -> Any:
        """Return a copy with names replaced and user-agent keys dropped, at any depth."""
        if isinstance(value, str):
            return self._pattern.sub(self._replace, value)
        if isinstance(value, dict):
            return {
                self.clean(k): self.clean(v)
                for k, v in value.items()
                if not self._USER_AGENT_KEY.fullmatch(k)
            }
        if isinstance(value, list):
            return [self.clean(v) for v in value]
        return value

    def save_mapping(self, path: Path) -> None:
        """Merge this mapping into the JSON file at path, keeping earlier entries."""
        saved = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(saved | self.mapping, indent=2, sort_keys=True), encoding="utf-8"
        )


def read_records(path: Path) -> Iterator[dict[str, Any]]:
    """Yield raw CloudTrail records from a webhook .jsonl or a CloudTrail .json/.json.gz."""
    if path.name.endswith(".jsonl"):
        with path.open(encoding="utf-8-sig") as lines:
            for number, line in enumerate(lines, 1):
                if not line.strip():
                    continue
                try:
                    yield json.loads(line)["event"]["detail"]
                except (ValueError, KeyError, TypeError) as exc:
                    raise ValueError(f"{path}:{number}: not a webhook event line") from exc
    elif path.name.endswith((".json", ".json.gz")):
        opener = gzip.open if path.name.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8-sig") as file:
            data = json.load(file)
        if not isinstance(data, dict) or not isinstance(data.get("Records"), list):
            raise ValueError(f"{path}: no CloudTrail Records array")
        yield from data["Records"]
    else:
        raise ValueError(f"{path}: expected .jsonl, .json or .json.gz")


def _identity(user: dict[str, Any]) -> str:
    """ARN if there is one. AWS services and cross-account callers do not have one."""
    if arn := user.get("arn"):
        return arn
    keys = ("principalId", "invokedBy", "userName", "accountId")
    return f"{user.get('type')}:{next((user[k] for k in keys if user.get(k)), 'unknown')}"


def _to_event(record: dict[str, Any], pseudonymizer: Pseudonymizer) -> Event:
    user = record.get("userIdentity") or {}
    issuer = (user.get("sessionContext") or {}).get("sessionIssuer") or {}
    fields = {
        "event_id": record.get("eventID"),
        "time": record.get("eventTime"),
        "source": record.get("eventSource"),
        "name": record.get("eventName"),
        "identity": _identity(user),
        "session_issuer": issuer.get("arn"),
        "source_ip": record.get("sourceIPAddress"),
        "region": record.get("awsRegion"),
        "error_code": record.get("errorCode"),
        "request_parameters": record.get("requestParameters"),
    }
    return Event.model_validate(pseudonymizer.clean(fields))


def normalize(records: Iterable[dict[str, Any]], pseudonymizer: Pseudonymizer) -> list[Event]:
    """Clean records, keep the first copy of each event_id, and sort by time."""
    events: dict[str, Event] = {}
    for record in records:
        event = _to_event(record, pseudonymizer)
        events.setdefault(event.event_id, event)
    return sorted(events.values(), key=event_order)


def load_events(paths: Iterable[Path], pseudonymizer: Pseudonymizer) -> list[Event]:
    """Normalize one or more recordings as a single stream. Files are only read."""
    return normalize((r for path in paths for r in read_records(path)), pseudonymizer)
