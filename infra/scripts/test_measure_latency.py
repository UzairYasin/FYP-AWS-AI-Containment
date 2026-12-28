import json

import measure_latency as m


def line(event_id, latency):
    record = {"event_id": event_id, "event_name": "CreateUser", "event_source": "iam.amazonaws.com",
              "event_time_utc": "t0", "received_utc": "t1", "latency_seconds": latency}
    return "{\"fyp_event\": " + json.dumps(record) + "}"


def test_parse_plain_and_prefixed_lines():
    assert m.parse_log_line(line("a", 5.0))["event_id"] == "a"
    assert m.parse_log_line("[INFO]\t2026\trid\t" + line("b", 7.5))["event_id"] == "b"


def test_parse_ignores_noise_and_null_latency():
    assert m.parse_log_line("START RequestId: 1") is None
    assert m.parse_log_line("{not json fyp_event") is None
    assert m.parse_log_line(line("c", None)) is None


def test_summarize():
    s = m.summarize([10, 20, 30, 40, 100])
    assert s["n"] == 5 and s["median"] == 30 and s["max"] == 100 and s["min"] == 10
    assert m.summarize([]) == {"n": 0}


def test_main_dedupes_on_rerun(tmp_path, capsys):
    saved = tmp_path / "lines.txt"
    saved.write_text("\n".join([line("a", 120.0), line("b", 180.0), "noise"]))
    csv_path = tmp_path / "latency.csv"
    args = ["--from-file", str(saved), "--csv", str(csv_path)]
    assert m.main(args) == 0
    assert m.main(args) == 0  # second run must add nothing
    out = capsys.readouterr().out
    assert "added 2 new events" in out and "added 0 new events" in out
    assert len(csv_path.read_text().strip().splitlines()) == 3  # header + 2 rows
