"""Tier-3 unit tests for the detection-coverage loop (free, no AWS, no ES).

These cover the PURE logic of range_tools.coverage — ATT&CK-tag normalisation,
coverage scoring, and ATT&CK Navigator layer emission. The pySigma compilation
and live-ES querying are exercised separately (importorskip / live-ES smoke),
so the free PR pipeline stays dependency-light.
"""

from __future__ import annotations

import pytest

from pathlib import Path

import range_tools.coverage as cov
from range_tools.coverage import (
    CoverageESError,
    CompiledRule,
    CoverageResult,
    coverage_score,
    measure,
    navigator_layer,
    normalize_attack_tag,
    query_hits,
    ran_from_scenarios,
)

REPO = Path(__file__).resolve().parents[2]
SCENARIOS = REPO / "scenarios"


class _Resp:
    """Minimal stand-in for a requests.Response."""

    def __init__(self, status_code=200, payload=None, text=""):
        self.status_code = status_code
        self._payload = (
            payload if payload is not None else {"hits": {"total": {"value": 0}}}
        )
        self.text = text

    def json(self):
        return self._payload


def _patch_post(monkeypatch, fn):
    monkeypatch.setattr(cov.requests, "post", fn)


@pytest.mark.parametrize(
    "tag,expected",
    [
        ("attack.t1059", "T1059"),
        ("attack.t1059.001", "T1059.001"),
        ("t1003.008", "T1003.008"),
        ("attack.T1003", "T1003"),  # already-upper input
        ("attack.t1059_001", "T1059.001"),  # underscore sub-technique form
    ],
)
def test_normalize_attack_tag_techniques(tag, expected):
    assert normalize_attack_tag(tag) == expected


@pytest.mark.parametrize(
    "tag",
    ["attack.execution", "attack.s0002", "attack.g0016", "cve.2021.44228", ""],
)
def test_normalize_attack_tag_non_techniques_return_none(tag):
    assert normalize_attack_tag(tag) is None


def test_coverage_score_basic():
    ran = {"T1059.004", "T1003.008", "T1087.001"}
    detected = {"T1003.008", "T1087.001", "T1499"}  # T1499 not in ran -> ignored
    score = coverage_score(ran, detected)
    assert score["techniques_run"] == 3
    assert score["techniques_detected"] == 2
    assert score["missed"] == ["T1059.004"]
    assert score["coverage_pct"] == pytest.approx(66.7, abs=0.1)


def test_coverage_score_empty_run_is_zero_not_crash():
    score = coverage_score(set(), {"T1059"})
    assert score["techniques_run"] == 0
    assert score["coverage_pct"] == 0.0
    assert score["missed"] == []


def test_navigator_layer_colours_ran_detected_missed():
    layer = navigator_layer(
        ran={"T1059.004", "T1003.008"},
        detected={"T1003.008"},
        name="phase-a-test",
    )
    assert layer["name"] == "phase-a-test"
    assert layer["domain"] == "enterprise-attack"
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    # detected technique -> green + score 100; ran-but-missed -> red + score 50
    assert by_id["T1003.008"]["score"] == 100
    assert by_id["T1059.004"]["score"] == 50
    assert by_id["T1003.008"]["color"] != by_id["T1059.004"]["color"]
    # legend present so the layer is self-describing
    assert layer["legendItems"]


def test_navigator_layer_is_valid_v4_5_shape():
    layer = navigator_layer(ran={"T1059"}, detected=set())
    assert layer["versions"]["layer"] == "4.5"
    assert isinstance(layer["techniques"], list)
    assert layer["techniques"][0]["techniqueID"] == "T1059"


def test_ran_from_scenarios_host_filter():
    """Run-set derivation honours host so a Windows run isn't scored on Linux TTPs."""
    windows = ran_from_scenarios(SCENARIOS, host="windows")
    linux = ran_from_scenarios(SCENARIOS, host="linux")
    # The bundled Windows example -> T1059.001 on windows, not in the linux set.
    assert "T1059.001" in windows
    assert "T1059.001" not in linux
    # The FIN6 linux pack contributes /etc/shadow credential access to linux only.
    assert "T1003.008" in linux
    assert "T1003.008" not in windows


def test_ran_from_scenarios_cross_platform_per_host():
    """A cross-platform manifest (apt41) scores each technique only on the host it ran on —
    its Linux ground-truth must not leak into the Windows run-set and vice-versa."""
    windows = ran_from_scenarios(SCENARIOS, host="windows")
    linux = ran_from_scenarios(SCENARIOS, host="linux")
    # apt41's fodhelper UAC bypass is the Windows leg only
    assert "T1548.002" in windows
    assert "T1548.002" not in linux
    # apt41's Unix-shell foothold is the Linux leg only
    assert "T1059.004" in linux
    assert "T1059.004" not in windows


def test_query_hits_raises_on_connection_error(monkeypatch):
    monkeypatch.setattr(cov.time, "sleep", lambda *_: None)  # skip retry backoff
    attempts = {"n": 0}

    def boom(*a, **k):
        attempts["n"] += 1
        raise cov.requests.RequestException("no route to host")

    _patch_post(monkeypatch, boom)
    with pytest.raises(CoverageESError):
        query_hits("https://localhost:19200", "winlogbeat-*", "process.name:x")
    assert attempts["n"] >= 3  # retried the transient connection failure


def test_query_hits_recovers_after_transient_stall(monkeypatch):
    """A single stalled query must retry and succeed, not abort the sweep."""
    monkeypatch.setattr(cov.time, "sleep", lambda *_: None)
    calls = {"n": 0}

    def post(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise cov.requests.RequestException("read timed out")
        return _Resp(200, {"hits": {"total": {"value": 3}}})

    _patch_post(monkeypatch, post)
    assert query_hits("https://es", "winlogbeat-*", "q") == 3


def test_query_hits_raises_on_auth_failure(monkeypatch):
    _patch_post(monkeypatch, lambda *a, **k: _Resp(401, text="unauthorized"))
    with pytest.raises(CoverageESError):
        query_hits("https://es", "winlogbeat-*", "q")


def test_query_hits_raises_on_missing_index(monkeypatch):
    _patch_post(monkeypatch, lambda *a, **k: _Resp(404, text="index_not_found"))
    with pytest.raises(CoverageESError):
        query_hits("https://es", "nope-*", "q")


def test_query_hits_returns_count_on_200(monkeypatch):
    _patch_post(
        monkeypatch, lambda *a, **k: _Resp(200, {"hits": {"total": {"value": 7}}})
    )
    assert query_hits("https://es", "winlogbeat-*", "q") == 7


def test_query_hits_400_is_per_query_not_systemic(monkeypatch):
    _patch_post(monkeypatch, lambda *a, **k: _Resp(400, text="parse_exception"))
    with pytest.raises(cov._QueryRejected):
        query_hits("https://es", "winlogbeat-*", "bad:(")


def test_measure_aborts_when_es_unreachable(monkeypatch):
    """A down tunnel must fail the run (after retries), NOT publish a 0% report."""

    monkeypatch.setattr(cov.time, "sleep", lambda *_: None)  # no real backoff in tests
    attempts = {"n": 0}

    def boom(*a, **k):
        attempts["n"] += 1
        raise cov.requests.RequestException("connection refused")

    _patch_post(monkeypatch, boom)
    rule = CompiledRule("r1", "t", {"T1059"}, queries=["process.name:x"])
    with pytest.raises(CoverageESError):
        measure({"T1059"}, [rule], "https://localhost:19200", "winlogbeat-*")
    assert attempts["n"] >= 3  # preflight retried the transient failure


def test_preflight_recovers_after_a_transient_stall(monkeypatch):
    """A single transient stall then success must NOT fail the run."""

    monkeypatch.setattr(cov.time, "sleep", lambda *_: None)
    calls = {"n": 0}

    def post(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise cov.requests.RequestException("read timed out")
        return _Resp(200, {"hits": {"total": {"value": 9}}})

    _patch_post(monkeypatch, post)
    assert cov.preflight("https://es", "winlogbeat-*", ("u", "p"), verify=False) == 9


def test_measure_skips_rejected_queries_without_failing(monkeypatch):
    """Preflight ok + a per-rule 400 -> counted as query_errors, not a hard fail."""

    def post(url, json=None, **k):
        # match_all preflight succeeds; any rule query gets a 400.
        if json and "match_all" in json.get("query", {}):
            return _Resp(200, {"hits": {"total": {"value": 5}}})
        return _Resp(400, text="parse_exception")

    _patch_post(monkeypatch, post)
    rule = CompiledRule("r1", "t", {"T1059"}, queries=["bad:("])
    res = measure({"T1059"}, [rule], "https://es", "winlogbeat-*")
    assert res.query_errors == 1
    assert res.detected == set()
    assert res.to_dict()["score"]["coverage_pct"] == 0.0


def test_measure_fails_on_empty_window(monkeypatch):
    """A scoped window with no telemetry must abort, not report 0% (review)."""
    monkeypatch.setattr(cov.time, "sleep", lambda *_: None)
    _patch_post(
        monkeypatch, lambda *a, **k: _Resp(200, {"hits": {"total": {"value": 0}}})
    )
    rule = CompiledRule("r1", "t", {"T1059"}, queries=["q"])
    with pytest.raises(CoverageESError):
        measure(
            {"T1059"},
            [rule],
            "https://es",
            "winlogbeat-*",
            window=("2020-01-01T00:00:00Z", "2020-01-02T00:00:00Z"),
        )


def test_measure_ok_when_window_has_data(monkeypatch):
    _patch_post(
        monkeypatch, lambda *a, **k: _Resp(200, {"hits": {"total": {"value": 5}}})
    )
    rule = CompiledRule("r1", "t", {"T1059"}, queries=["q"])
    res = measure({"T1059"}, [rule], "https://es", "winlogbeat-*", window=("a", "b"))
    assert "T1059" in res.detected


def test_evaluate_expected_detections_runs_query(monkeypatch):
    """The Windows scenario's expected_detection has a runnable query -> evaluated."""
    _patch_post(
        monkeypatch, lambda *a, **k: _Resp(200, {"hits": {"total": {"value": 1}}})
    )
    eds = cov.evaluate_expected_detections(
        SCENARIOS,
        "https://es",
        "winlogbeat-*",
        host="windows",
        auth=("u", "p"),
        verify=False,
    )
    t1059 = [e for e in eds if e["scenario"] == "t1059-encoded-powershell"]
    assert t1059 and t1059[0]["status"] == "fired"


def test_evaluate_expected_detections_marks_queryless(monkeypatch):
    """Linux APT scenarios declare expected_detections WITHOUT a query -> not faked green."""
    _patch_post(
        monkeypatch, lambda *a, **k: _Resp(200, {"hits": {"total": {"value": 0}}})
    )
    eds = cov.evaluate_expected_detections(
        SCENARIOS,
        "https://es",
        "auditbeat-*",
        host="linux",
        auth=("u", "p"),
        verify=False,
    )
    assert eds
    assert all(e["status"] == "not-evaluated" for e in eds)


def test_measure_aborts_when_no_rules_compiled():
    """Empty/typoed rules dir (nothing compiled) must abort, not report a 0-rule success."""
    with pytest.raises(CoverageESError):
        measure({"T1059"}, [], "https://es", "winlogbeat-*")
    all_failed = [CompiledRule("r", "t", set(), queries=[], error="boom")]
    with pytest.raises(CoverageESError):
        measure({"T1059"}, all_failed, "https://es", "winlogbeat-*")


def test_measure_batches_and_aggregates(monkeypatch):
    """batch_size splits the query phase and aggregates detected/matched across batches."""
    monkeypatch.setattr(cov, "preflight", lambda *a, **k: 10)
    monkeypatch.setattr(cov.time, "sleep", lambda *_: None)
    monkeypatch.setattr(cov, "query_hits", lambda *a, **k: 1)  # everything matches
    rules = [
        CompiledRule(f"r{i}", "t", {f"T10{i:02d}"}, queries=["q"]) for i in range(5)
    ]
    res = measure({f"T10{i:02d}" for i in range(5)}, rules, "es", "idx", batch_size=2)
    assert res.rules_matched == 5
    assert res.rules_errored == 0
    assert len(res.detected) == 5


def test_measure_skips_failed_batch_and_continues(monkeypatch):
    """A batch that stays failed (e.g. heap/429) is recorded as errored; others still run."""
    monkeypatch.setattr(cov, "preflight", lambda *a, **k: 10)
    monkeypatch.setattr(cov.time, "sleep", lambda *_: None)

    def qh(es, idx, q, *a, **k):
        if q == "BAD":
            raise cov.CoverageESError("Elasticsearch overloaded (HTTP 429)")
        return 1

    monkeypatch.setattr(cov, "query_hits", qh)
    good = [
        CompiledRule(f"g{i}", "t", {f"T20{i:02d}"}, queries=["ok"]) for i in range(2)
    ]
    bad = [
        CompiledRule(f"b{i}", "t", {f"T30{i:02d}"}, queries=["BAD"]) for i in range(2)
    ]
    rules = good + bad  # batch_size 2 -> batch1 ok, batch2 fails
    ran = set().union(*[r.techniques for r in rules])
    res = measure(ran, rules, "es", "idx", batch_size=2, batch_retries=1)
    assert res.rules_matched == 2
    assert res.rules_errored == 2  # the bad batch skipped, run NOT aborted
    assert {"T2000", "T2001"} <= res.detected


def test_measure_raises_when_all_batches_fail(monkeypatch):
    """If every batch fails it is a systemic failure -> raise, not a fake 0%."""
    monkeypatch.setattr(cov, "preflight", lambda *a, **k: 10)
    monkeypatch.setattr(cov.time, "sleep", lambda *_: None)
    monkeypatch.setattr(
        cov,
        "query_hits",
        lambda *a, **k: (_ for _ in ()).throw(cov.CoverageESError("429")),
    )
    rules = [CompiledRule("r", "t", {"T1"}, queries=["q"])]
    with pytest.raises(CoverageESError):
        measure({"T1"}, rules, "es", "idx", batch_size=1)


def test_coverage_result_to_dict_roundtrips():
    res = CoverageResult(
        ran={"T1059", "T1003"},
        detected={"T1059"},
        rules_total=10,
        rules_compiled=8,
        rules_matched=3,
    )
    d = res.to_dict()
    assert d["score"]["coverage_pct"] == pytest.approx(50.0)
    assert d["rules_total"] == 10
    assert d["rules_compiled"] == 8
    assert d["rules_matched"] == 3
