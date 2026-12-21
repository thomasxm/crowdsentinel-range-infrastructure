"""Tier-3 unit tests for the OTRF Security-Datasets ingester (free, no AWS, no ES)."""

import importlib.util
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
MOD = REPO / "scripts" / "ingest_security_datasets.py"


def _load():
    spec = importlib.util.spec_from_file_location("ingest_sd", MOD)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_normalize_ts():
    m = _load()
    # space-separated Mordor form -> ISO8601 with T and Z
    assert m._normalize_ts("2020-10-18 07:50:06.220") == "2020-10-18T07:50:06.220Z"
    # already-ISO passes through unchanged
    assert m._normalize_ts("2020-11-02T04:39:08.640Z") == "2020-11-02T04:39:08.640Z"
    # zoned value not double-stamped
    assert m._normalize_ts("2020-11-02T04:39:08+00:00") == "2020-11-02T04:39:08+00:00"
    assert m._normalize_ts("") == ""


def test_flatten_event_normalizes_timestamp():
    m = _load()
    doc = m.flatten_mordor_event(
        {"Channel": "Security", "EventID": 1, "TimeCreated": "2020-10-18 07:50:06.220"},
        "f.json",
        "T1003.001",
        "ds",
    )
    assert doc["@timestamp"] == "2020-10-18T07:50:06.220Z"


def test_flatten_promotes_sysmon_process_fields_to_ecs():
    """Sysmon EID1 Image/CommandLine promoted to ECS so ECS-field rules match (review P2)."""
    m = _load()
    doc = m.flatten_mordor_event(
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1,
            "Image": "C:\\Windows\\System32\\whoami.exe",
            "CommandLine": "whoami /all",
        },
        "f.json",
        "T1033",
        "ds",
    )
    assert doc["process.executable"] == "C:\\Windows\\System32\\whoami.exe"
    assert doc["process.name"] == "whoami.exe"
    assert doc["process.command_line"] == "whoami /all"
    # raw copies still present (parity with evtx corpus)
    assert doc["winlog.event_data.Image"] == "C:\\Windows\\System32\\whoami.exe"


def test_flatten_mordor_event_shape():
    m = _load()
    doc = m.flatten_mordor_event(
        {
            "Channel": "Security",
            "EventID": 4688,
            "Hostname": "WIN-1",
            "TimeCreated": "2026-06-27T10:00:00Z",
            "CommandLine": "whoami /all",
        },
        "sample.json",
        "T1059.001",
        "demo_dataset",
    )
    assert doc["event.code"] == "4688"
    assert doc["winlog.channel"] == "Security"
    assert doc["winlog.event_data.CommandLine"] == "whoami /all"
    assert doc["labels.mitre_technique"] == "T1059.001"
    assert "T1059.001" in doc["tags"]
    assert doc["host.os.type"] == "windows"


def test_ensure_index_creates_keyword_mapping_on_404(monkeypatch):
    m = _load()
    calls = {"head": 0, "put": None}

    class _R:
        def __init__(self, code):
            self.status_code = code

    def fake_head(url, **k):
        calls["head"] += 1
        return _R(404)

    def fake_put(url, json=None, **k):
        calls["put"] = json
        return _R(200)

    monkeypatch.setattr(m.requests, "head", fake_head)
    monkeypatch.setattr(m.requests, "put", fake_put)
    m.ensure_index("http://es", "securitydatasets-mordor", None, False)

    assert calls["head"] == 1
    props = calls["put"]["mappings"]["properties"]
    # The identifier fields CrowdSentinel aggregates without .keyword must be keyword.
    assert props["event.code"] == {"type": "keyword"}
    assert props["winlog.channel"] == {"type": "keyword"}


def test_ensure_index_skips_when_index_exists(monkeypatch):
    m = _load()
    put_called = {"n": 0}

    class _R:
        status_code = 200

    monkeypatch.setattr(m.requests, "head", lambda url, **k: _R())
    monkeypatch.setattr(
        m.requests,
        "put",
        lambda *a, **k: put_called.__setitem__("n", put_called["n"] + 1),
    )
    m.ensure_index("http://es", "existing", None, False)
    assert put_called["n"] == 0  # never clobbers an existing mapping


class _BulkResp:
    status_code = 200

    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


def test_bulk_index_counts_item_failures(monkeypatch):
    """HTTP 200 + errors:true must surface failed docs, not be reported as success."""
    m = _load()
    payload = {
        "errors": True,
        "items": [
            {"index": {"status": 201}},
            {
                "index": {
                    "status": 400,
                    "error": {"type": "mapper_parsing_exception", "reason": "bad date"},
                }
            },
        ],
    }
    monkeypatch.setattr(m.requests, "post", lambda *a, **k: _BulkResp(payload))
    indexed, failed, err = m.bulk_index(
        "http://es", "idx", [{"a": 1}, {"b": 2}], None, False
    )
    assert indexed == 1
    assert failed == 1
    assert "mapper_parsing_exception" in err


def test_bulk_index_all_ok(monkeypatch):
    m = _load()
    monkeypatch.setattr(
        m.requests, "post", lambda *a, **k: _BulkResp({"errors": False})
    )
    indexed, failed, err = m.bulk_index("http://es", "idx", [{"a": 1}], None, False)
    assert (indexed, failed, err) == (1, 0, "")


def _zip_bytes(events):
    import io
    import json as _json
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("d.json", "\n".join(_json.dumps(e) for e in events))
    return buf.getvalue()


def test_parse_assigns_deterministic_id_idempotent():
    """Re-parsing the same dataset yields the same _ids -> re-ingest overwrites (P2)."""
    m = _load()
    raw = _zip_bytes(
        [
            {
                "Channel": "Security",
                "EventID": 1,
                "TimeCreated": "2020-10-18 07:50:06.220",
            },
            {
                "Channel": "Security",
                "EventID": 4688,
                "TimeCreated": "2020-10-18 07:50:07.000",
            },
        ]
    )
    a = m.parse_dataset_zip(raw, "T1003.001", "slug")
    b = m.parse_dataset_zip(raw, "T1003.001", "slug")
    assert [d["_id"] for d in a] == [d["_id"] for d in b]  # stable across runs
    assert a[0]["_id"] != a[1]["_id"]  # distinct per doc
    assert all(d["_id"] for d in a)


def test_bulk_index_uses_id_action(monkeypatch):
    m = _load()
    captured = {}

    def post(url, data=None, **k):
        captured["body"] = data.decode() if isinstance(data, bytes) else data
        return _BulkResp({"errors": False})

    monkeypatch.setattr(m.requests, "post", post)
    m.bulk_index(
        "http://es", "idx", [{"_id": "abc123", "event.code": "1"}], None, False
    )
    assert '"_id": "abc123"' in captured["body"]
    assert (
        '"_id"' not in captured["body"].split("\n")[1]
    )  # _id not left in the doc body


# --------------------------------------------------------------------------
# Tier 1 — timeline spread (rebase). All offline, deterministic, no AWS/ES.
# --------------------------------------------------------------------------
def test_epoch_iso_roundtrip():
    m = _load()
    iso = "2026-07-05T16:15:14.220Z"
    e = m._parse_iso_epoch(iso)
    assert m._epoch_to_iso(e) == iso  # ms precision + Z preserved
    assert m._parse_iso_epoch("") is None
    assert m._parse_iso_epoch("not-a-date") is None


def test_dataset_anchor_deterministic_and_in_window():
    m = _load()
    t0 = m._parse_iso_epoch("2026-07-05T17:00:00Z")
    a1 = m.dataset_anchor_epoch("slugA", t0, 60)
    a2 = m.dataset_anchor_epoch("slugA", t0, 60)
    assert a1 == a2  # pure function -> idempotent re-ingest
    # never within the last min_days_back(=2) days, never older than window (+weekend nudge)
    assert a1 <= t0 - 1 * 86400
    assert a1 >= t0 - (60 + 3) * 86400


def test_dataset_anchor_lands_on_business_weekday():
    m = _load()
    t0 = m._parse_iso_epoch("2026-07-05T17:00:00Z")
    for slug in ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]:
        dt = datetime.fromtimestamp(
            m.dataset_anchor_epoch(slug, t0, 90), tz=timezone.utc
        )
        assert dt.weekday() <= 4  # Mon..Fri (weekends nudged off)
        assert 8 <= dt.hour <= 17  # business hours


def test_rebase_preserves_offsets_deterministic_and_immutable():
    m = _load()
    t0 = m._parse_iso_epoch("2026-07-05T17:00:00Z")
    docs = [
        {"@timestamp": "2020-10-18T07:50:06.000Z", "event.code": "1"},
        {"@timestamp": "2020-10-18T07:50:36.000Z", "event.code": "1"},  # +30s
        {"@timestamp": "2020-10-18T07:51:06.000Z", "event.code": "1"},  # +60s
    ]
    a = m.rebase_docs(docs, "slug", t0, 60)
    b = m.rebase_docs(docs, "slug", t0, 60)
    assert [d["@timestamp"] for d in a] == [d["@timestamp"] for d in b]  # idempotent
    e0 = m._parse_iso_epoch(a[0]["@timestamp"])
    e1 = m._parse_iso_epoch(a[1]["@timestamp"])
    e2 = m._parse_iso_epoch(a[2]["@timestamp"])
    assert round(e1 - e0) == 30  # intra-capture spacing preserved
    assert round(e2 - e0) == 60
    assert t0 - (60 + 3) * 86400 <= e0 <= t0  # inside the window, not in the future
    assert docs[0]["@timestamp"] == "2020-10-18T07:50:06.000Z"  # input untouched
    assert a[0]["event.code"] == "1"  # other fields carried through


def test_rebase_disabled_is_noop():
    m = _load()
    docs = [{"@timestamp": "2020-10-18T07:50:06.000Z"}]
    assert m.rebase_docs(docs, "slug", 1.0e9, 0) is docs  # window<=0 -> untouched


def test_rebase_undated_events_pinned_to_anchor():
    m = _load()
    t0 = m._parse_iso_epoch("2026-07-05T17:00:00Z")
    anchor = m.dataset_anchor_epoch("slug", t0, 30)
    out = m.rebase_docs([{"event.code": "1"}], "slug", t0, 30)  # no @timestamp
    assert m._parse_iso_epoch(out[0]["@timestamp"]) == anchor


def test_resolve_anchor_prefers_explicit_arg(tmp_path):
    m = _load()
    e = m.resolve_anchor_epoch("2026-07-05T16:15:14Z", str(tmp_path))
    assert e == m._parse_iso_epoch("2026-07-05T16:15:14Z")


def test_resolve_anchor_reads_latest_manifest_end(tmp_path):
    m = _load()
    (tmp_path / "attack-linux.json").write_text(
        json.dumps({"end": "2026-07-05T16:15:14Z"})
    )
    (tmp_path / "attack-windows.json").write_text(
        json.dumps({"end": "2026-07-05T16:24:34Z"})
    )
    e = m.resolve_anchor_epoch("", str(tmp_path))
    assert e == m._parse_iso_epoch("2026-07-05T16:24:34Z")  # latest end wins


def test_resolve_anchor_explicit_now_opts_into_wallclock(tmp_path):
    m = _load()
    before = time.time()
    assert m.resolve_anchor_epoch("now", str(tmp_path)) >= before  # 'now' = opt-in


def test_resolve_anchor_invalid_arg_fails_closed(tmp_path):
    m = _load()
    with pytest.raises(m.AnchorError):  # typo must NOT silently degrade to now()
        m.resolve_anchor_epoch("not-a-date", str(tmp_path))


def test_resolve_anchor_no_manifest_fails_closed(tmp_path):
    m = _load()
    with pytest.raises(m.AnchorError):  # empty dir + no anchor -> refuse, don't drift
        m.resolve_anchor_epoch("", str(tmp_path))


def test_baseline_manifest_window_is_superset_of_rebased_events(tmp_path):
    """review finding #1: the recorded coverage window must contain every rebased event
    (else a coverage run reports false misses on the spread corpus)."""
    m = _load()
    t0 = m._parse_iso_epoch("2026-07-05T16:24:34Z")
    window = 60
    all_epochs = []
    for slug in ["a", "b", "c", "d", "e", "f"]:
        docs = [
            {"@timestamp": "2020-10-18T07:50:06.000Z"},
            {"@timestamp": "2020-10-18T07:55:06.000Z"},
        ]
        for d in m.rebase_docs(docs, slug, t0, window):
            all_epochs.append(m._parse_iso_epoch(d["@timestamp"]))

    path = m.write_baseline_manifest(
        str(tmp_path), "securitydatasets-mordor", window, t0, ["T1087.001", "T1003.001"]
    )
    man = json.load(open(path))
    since = m._parse_iso_epoch(man["since"])
    until = m._parse_iso_epoch(man["until"])
    assert since <= min(all_epochs)  # window is a SUPERSET — no rebased event before it
    assert max(all_epochs) <= until  # ... and none after it
    assert man["index"] == "securitydatasets-mordor"
    assert man["window_days"] == window
    assert man["techniques"] == ["T1003.001", "T1087.001"]  # sorted
