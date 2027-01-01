"""All fixtures are invented. 111122223333 is an AWS documentation account ID."""
import gzip
import json
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from containment import Event, Pseudonymizer, load_events, normalize

ACCOUNT = "111122223333"
ROLE = "stratus-red-team-demo-role"

def record(event_id="e1", time="2026-01-05T10:00:00Z", **overrides):
    return {
        "eventID": event_id,
        "eventTime": time,
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateAccessKey",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.7",
        "userAgent": "stratus-red-team_invented",
        "requestParameters": {"userName": "alice"},
        "responseElements": {"ignored": "yes"},
        "userIdentity": {
            "type": "AssumedRole",
            "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/cli",
            "sessionContext": {
                "sessionIssuer": {"arn": f"arn:aws:iam::{ACCOUNT}:role/{ROLE}"}
            },
        },
    } | overrides

def write_jsonl(path, records):
    lines = [
        {"forwarder_received_at": "2026-01-05T10:00:05+00:00", "event": {"detail": r}}
        for r in records
    ]
    path.write_text("\n".join(map(json.dumps, lines)) + "\n\n", encoding="utf-8")
    return path


def one(rec, test_names=()):
    return normalize([rec], Pseudonymizer(test_names))[0]


# --- 1. Input formats and the typed model ---


def test_all_input_formats_give_the_same_events(tmp_path):
    records = [record("e1"), record("e2", "2026-01-05T10:00:01Z")]
    jsonl = write_jsonl(tmp_path / "run.jsonl", records)
    plain = tmp_path / "trail.json"
    plain.write_text(json.dumps({"Records": records}), encoding="utf-8")
    zipped = tmp_path / "trail.json.gz"
    zipped.write_bytes(gzip.compress(plain.read_bytes()))

    results = [load_events([p], Pseudonymizer([])) for p in (jsonl, plain, zipped)]

    assert [e.event_id for e in results[0]] == ["e1", "e2"]
    assert results[0] == results[1] == results[2]


def test_model_fields():
    event = one(record(errorCode="AccessDenied"))
    assert set(Event.model_fields) == {
        "event_id", "time", "source", "name", "identity", "session_issuer",
        "source_ip", "region", "error_code", "request_parameters",
    }
    assert event.time == datetime(2026, 1, 5, 10, tzinfo=timezone.utc)
    assert (event.source, event.name) == ("iam.amazonaws.com", "CreateAccessKey")
    assert (event.source_ip, event.region) == ("198.51.100.7", "us-east-1")
    assert event.error_code == "AccessDenied"
    assert event.request_parameters == {"userName": "alice"}


def test_time_is_converted_to_utc():
    event = one(record(time="2026-01-05T15:00:00+05:00"))
    assert event.time.hour == 10
    assert event.time.utcoffset() == timedelta(0)


def test_time_without_zone_is_rejected():
    with pytest.raises(ValidationError):
        one(record(time="2026-01-05T10:00:00"))


def test_null_parameters_and_caller_without_arn():
    event = one(record(
        requestParameters=None,
        userIdentity={"type": "AWSAccount", "principalId": "AIDAINVENTED"},
    ))
    assert event.request_parameters is None
    assert event.identity == "AWSAccount:AIDAINVENTED"
    assert event.session_issuer is None


@pytest.mark.parametrize(
    ("name", "content"),
    [("a.jsonl", '{"event": {}}'), ("a.jsonl", "{cut off"), ("a.json", "{}"), ("a.txt", "")],
)
def test_bad_files_fail_loudly(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="a\\."):
        load_events([path], Pseudonymizer([]))


# --- 2. User agent and pseudonyms ---


def test_user_agent_is_dropped_at_any_depth():
    params = {"a": [{"userAgent": "tool-x", "keep": 1}], "User-Agent": "tool-x"}
    event = one(record(userAgent="tool-x", requestParameters=params))
    assert event.request_parameters == {"a": [{"keep": 1}]}
    assert "tool-x" not in event.model_dump_json()


def test_names_are_replaced_everywhere_and_consistently():
    params = {
        "roleName": ROLE,
        "policyDocument": json.dumps({"Resource": f"arn:aws:iam::{ACCOUNT}:role/{ROLE}"}),
        "tags": [{"key": "StratusRedTeam", "value": "true"}],
        "nested": {"list": [f"{ROLE}.s3.amazonaws.com", 7, None]},
        ROLE: "as a key",
    }
    pseudonymizer = Pseudonymizer([])
    event = normalize([record(requestParameters=params)], pseudonymizer)[0]

    alias = {v: k for k, v in pseudonymizer.mapping.items()}[ROLE]
    out = event.request_parameters
    assert "stratus" not in event.model_dump_json().lower()
    assert event.identity == f"arn:aws:sts::{ACCOUNT}:assumed-role/{alias}/cli"
    assert event.session_issuer == f"arn:aws:iam::{ACCOUNT}:role/{alias}"
    assert out["roleName"] == alias
    assert json.loads(out["policyDocument"])["Resource"].endswith(f"role/{alias}")
    assert out["nested"]["list"] == [f"{alias}.s3.amazonaws.com", 7, None]
    assert out[alias] == "as a key"


def test_test_role_names_are_replaced_as_whole_names():
    params = {
        "roleName": "attacker-sim",
        "longer": "attacker-sim-admin",
        "encoded": "role%2Fattacker-sim%22",
        "generated": "fyp-test-user-1-1",
        "unrelated": "myattacker-simulator",
    }
    pseudonymizer = Pseudonymizer(["attacker-sim", "attacker-sim-admin"])
    out = normalize([record(requestParameters=params)], pseudonymizer)[0].request_parameters

    alias = {v: k for k, v in pseudonymizer.mapping.items()}
    assert out == {
        "roleName": alias["attacker-sim"],
        "longer": alias["attacker-sim-admin"],
        "encoded": f"role%2F{alias['attacker-sim']}%22",
        "generated": alias["fyp-test-user-1-1"],
        "unrelated": "myattacker-simulator",
    }


@pytest.mark.parametrize("name", ["stratus-red-team-secret-0", "attacker-secret"])
def test_secret_arn_and_secret_name_share_a_pseudonym(name):
    params = {"name": name, "arn": f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:{name}-Ab12Cd"}
    out = one(record(requestParameters=params), ["attacker-secret"]).request_parameters
    assert out["arn"].endswith(f":secret:{out['name']}-Ab12Cd")


def test_pseudonyms_do_not_depend_on_order_or_run():
    a, b = Pseudonymizer([]), Pseudonymizer([])
    names = ["stratus-red-team-a", "stratus-red-team-b"]
    assert [a.clean(n) for n in names] == [b.clean(n) for n in reversed(names)][::-1]
    assert a.clean(names[0]) != a.clean(names[1])


def test_raw_file_unchanged_and_mapping_stored_separately(tmp_path):
    raw = write_jsonl(tmp_path / "run.jsonl", [record()])
    before = raw.read_bytes()
    pseudonymizer = Pseudonymizer([])
    events = load_events([raw], pseudonymizer)
    mapping_file = tmp_path / "private" / "mapping.json"
    pseudonymizer.save_mapping(mapping_file)

    assert raw.read_bytes() == before
    assert ROLE in json.loads(mapping_file.read_text(encoding="utf-8")).values()
    assert all(ROLE not in e.model_dump_json() for e in events)


def test_input_record_is_not_mutated():
    rec = record(requestParameters={"roleName": ROLE, "userAgent": "x"})
    before = json.dumps(rec)
    one(rec)
    assert json.dumps(rec) == before


def test_saving_keeps_earlier_mapping_entries(tmp_path):
    path = tmp_path / "mapping.json"
    for name in ("stratus-red-team-a", "stratus-red-team-b"):
        pseudonymizer = Pseudonymizer([])
        pseudonymizer.clean(name)
        pseudonymizer.save_mapping(path)
    assert set(json.loads(path.read_text(encoding="utf-8")).values()) == {
        "stratus-red-team-a", "stratus-red-team-b",
    }


# --- 3. Deduplicate and sort ---


def test_deduplicates_across_files_and_sorts_by_time(tmp_path):
    late, early = record("late", "2026-01-05T10:09:00Z"), record("early")
    a = write_jsonl(tmp_path / "a.jsonl", [late, early, late])
    b = tmp_path / "b.json"
    b.write_text(json.dumps({"Records": [early]}), encoding="utf-8")
    assert [e.event_id for e in load_events([a, b], Pseudonymizer([]))] == ["early", "late"]


def test_same_second_events_have_a_stable_order():
    records = [record("b"), record("a")]
    for order in (records, records[::-1]):
        assert [e.event_id for e in normalize(order, Pseudonymizer([]))] == ["a", "b"]
