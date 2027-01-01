"""Group normalized events into sessions, one identity at a time."""
from __future__ import annotations

import hashlib
from collections.abc import Iterable
from datetime import datetime, timedelta

from pydantic import BaseModel, ConfigDict

from containment.normalize import Event, event_order

DEFAULT_GAP = timedelta(minutes=15)
DEFAULT_MAX_LENGTH = timedelta(minutes=60)


class Session(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    session_id: str
    principal: str
    start: datetime
    end: datetime
    events: tuple[Event, ...]


def _build(principal: str, events: list[Event]) -> Session:
    first = events[0]
    # Built from the first event only, so the ID stays the same while a live session grows.
    key = f"{principal}|{first.time.isoformat()}|{first.event_id}"
    return Session(
        session_id="sess-" + hashlib.sha256(key.encode()).hexdigest()[:16],
        principal=principal,
        start=first.time,
        end=events[-1].time,
        events=tuple(events),
    )


def sessionize(
    events: Iterable[Event],
    gap: timedelta = DEFAULT_GAP,
    max_length: timedelta = DEFAULT_MAX_LENGTH,
) -> list[Session]:
    """Group by role ARN (session issuer), or by the caller's own ARN if there is none.

    A new session starts when an event comes `gap` or more after the previous event, or
    `max_length` or more after the first event of the session.
    """
    groups: dict[str, list[list[Event]]] = {}
    for event in sorted(events, key=event_order):
        chunks = groups.setdefault(event.session_issuer or event.identity, [])
        if (
            not chunks
            or event.time - chunks[-1][-1].time >= gap
            or event.time - chunks[-1][0].time >= max_length
        ):
            chunks.append([])
        chunks[-1].append(event)
    sessions = [_build(principal, chunk) for principal, chunks in groups.items() for chunk in chunks]
    return sorted(sessions, key=lambda s: (s.start, s.session_id))
