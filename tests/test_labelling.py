"""S2-09: tests for the session builder, using invented data only."""
import gzip
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_sessions as bs  # noqa: E402
import make_labels as ml  # noqa: E402

ROLES = {"orders-worker", "reports-worker"}


def event(event_id, time, name="ListSecrets", role="orders-worker", key="ASIAAAAAAAAAAAAAAAAA", **extra):
    return {"eventID": event_id, "eventTime": time, "eventName": name,
            "userIdentity": {"type": "AssumedRole", "accessKeyId": key,
                             "sessionContext": {"sessionIssuer": {"userName": role}}}, **extra}


def test_duplicates_removed_sorted_and_digests_skipped(tmp_path):
    records = [event("b", "2026-12-31T10:01:00Z"), event("a", "2026-12-31T10:00:00Z")]
    for name in ("one.json.gz", "two.json.gz"):
        with gzip.open(tmp_path / name, "wt") as handle:
            json.dump({"Records": records}, handle)
    (tmp_path / "CloudTrail-Digest").mkdir()
    (tmp_path / "CloudTrail-Digest" / "d.json").write_text("not json")
    assert [e["eventID"] for e in bs.read_events(tmp_path)] == ["a", "b"]


def test_gap_and_access_key_split_sessions():
    events = [event("a", "2026-12-31T10:00:00Z"), event("b", "2026-12-31T10:10:00Z"),
              event("c", "2026-12-31T10:30:00Z"),
              event("d", "2026-12-31T10:30:01Z", key="ASIABBBBBBBBBBBBBBBB")]
    assert [len(s["events"]) for s in bs.sessionize(events, ROLES, gap_minutes=15)] == [2, 1, 1]


def test_concurrent_keys_merge_but_later_activity_does_not():
    events = [event("a", "2026-12-31T10:00:00Z"),
              event("b", "2026-12-31T10:00:01Z", key="ASIABBBBBBBBBBBBBBBB"),
              event("c", "2026-12-31T10:00:09Z", key="ASIACCCCCCCCCCCCCCCC")]
    merged = bs.merge_concurrent(bs.sessionize(events, ROLES))
    assert [len(s["events"]) for s in merged] == [2, 1]


def test_clock_offset_matches_the_right_run(tmp_path, monkeypatch):
    log, sessions, out = (tmp_path / n for n in ("log.csv", "s.csv", "out.csv"))
    role = "arn:aws:iam::<account-id>:role/fyp-victim/orders-worker"
    log.write_text("run_id,scenario_id,start_utc,end_utc,attacker_principal_arn\n"
                   f"r2,C2,2026-12-31T15:01:54Z,2026-12-31T15:01:59Z,{role}\n"
                   f"r3,C3,2026-12-31T15:02:11Z,2026-12-31T15:02:30Z,{role}\n"
                   f"r4,C4,2026-12-31T15:02:36Z,2026-12-31T15:02:43Z,{role}\n")
    sessions.write_text("session_id,role_name,start_utc,end_utc\n"
                        "a,orders-worker,2026-12-31T15:02:52Z,2026-12-31T15:02:55Z\n"
                        "b,orders-worker,2026-12-31T15:03:09Z,2026-12-31T15:03:26Z\n"
                        "c,orders-worker,2026-12-31T15:03:34Z,2026-12-31T15:03:39Z\n")
    monkeypatch.setattr(sys, "argv", ["x", "--sessions", str(sessions), "--run-log", str(log),
                                      "--out", str(out), "--clock-offset", "57"])
    ml.main()
    labels = ml.read_rows(out, {"session_id"})
    assert [row["scenario_id"] for row in labels] == ["C2", "C3", "C4"]


def test_other_identities_and_tool_check_are_ignored():
    events = [event("a", "2026-12-31T10:00:00Z", role="admin"),
              event("b", "2026-12-31T10:00:01Z", name="DescribeAccountAttributes")]
    assert bs.sessionize(events, ROLES) == []


def test_identifying_values_are_replaced():
    pseudonyms = bs.Pseudonyms(ROLES)
    raw = event("a", "2026-12-31T10:00:00Z", sourceIPAddress="203.0.113.7", requestParameters={
        "roleArn": "arn:aws:iam::123456789012:role/orders-worker",
        "bucket": "stratus-red-team-abc", "ips": ["198.51.100.4"]})
    text = json.dumps(bs.cleaned("s-1", raw, "orders-worker", pseudonyms))
    for secret in ("123456789012", "orders-worker", "stratus", "203.0.113.7", "198.51.100.4"):
        assert secret not in text


def test_label_helpers():
    assert ml.label_of("C1") == "attack" and ml.label_of("N2") == "benign"
    assert ml.role_of("arn:aws:sts::<account-id>:assumed-role/orders-worker/x") == "orders-worker"
    assert ml.parse_time("2026-12-31T10:00:00.1234567Z").microsecond == 123456
