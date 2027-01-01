from datetime import datetime, timedelta, timezone

from containment import Event, sessionize

T0 = datetime(2026, 1, 5, 10, tzinfo=timezone.utc)
ROLE = "arn:aws:iam::111122223333:role/app"
USER = "arn:aws:iam::111122223333:user/alice"


def event(event_id, minutes, identity=USER, issuer=None):
    return Event(
        event_id=event_id,
        time=T0 + timedelta(minutes=minutes),
        source="s3.amazonaws.com",
        name="ListBuckets",
        identity=identity,
        session_issuer=issuer,
        source_ip="198.51.100.7",
        region="us-east-1",
        error_code=None,
        request_parameters=None,
    )


def ids(sessions):
    return [[e.event_id for e in s.events] for s in sessions]


def test_groups_by_role_arn_or_user_arn():
    sts = "arn:aws:sts::111122223333:assumed-role/app/"
    sessions = sessionize([
        event("r1", 0, sts + "one", ROLE),
        event("u1", 1),
        event("r2", 2, sts + "two", ROLE),
    ])
    assert ids(sessions) == [["r1", "r2"], ["u1"]]
    assert [s.principal for s in sessions] == [ROLE, USER]
    assert (sessions[0].start, sessions[0].end) == (T0, T0 + timedelta(minutes=2))


def test_new_session_after_15_minute_gap():
    just_under = 15 - 1 / 60
    assert ids(sessionize([event("a", 0), event("b", just_under)])) == [["a", "b"]]
    assert ids(sessionize([event("a", 0), event("b", 15)])) == [["a"], ["b"]]


def test_other_identities_do_not_bridge_a_gap():
    events = [event("a", 0), event("x", 10, ROLE), event("b", 20)]
    assert ids(sessionize(events)) == [["a"], ["x"], ["b"]]


def test_new_session_at_60_minutes():
    sessions = sessionize([event(f"{m:03}", m) for m in range(0, 130, 10)])
    assert [s.start for s in sessions] == [T0 + timedelta(minutes=m) for m in (0, 60, 120)]
    assert [len(s.events) for s in sessions] == [6, 6, 1]


def test_gap_and_length_are_configurable():
    events = [event("a", 0), event("b", 4), event("c", 8)]
    assert ids(sessionize(events)) == [["a", "b", "c"]]
    assert ids(sessionize(events, gap=timedelta(minutes=4))) == [["a"], ["b"], ["c"]]
    assert ids(sessionize(events, max_length=timedelta(minutes=8))) == [["a", "b"], ["c"]]


def test_session_ids_are_deterministic_and_unique():
    events = [event("a", 0), event("b", 5), event("c", 30), event("d", 0, ROLE)]
    sessions = sessionize(events)
    assert sessionize(reversed(events)) == sessions
    assert len({s.session_id for s in sessions}) == 3
    # Fixed value: fails if the ID ever depends on the process, or if its recipe changes.
    assert sessionize(events[:1])[0].session_id == "sess-e8f9e613c280d690"


def test_session_id_is_stable_while_the_session_grows():
    first, second = event("a", 0), event("b", 5)
    assert sessionize([first])[0].session_id == sessionize([first, second])[0].session_id
