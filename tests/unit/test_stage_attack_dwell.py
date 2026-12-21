"""Unit tests for the DWELL=1 dwell-staging core (design §5, Tier 3).

Covers the PURE planning logic (offline, no ES): deterministic per-phase backdating that
reuses the Tier-1 rebase machinery, phase mapping from the on-box stage sidecar, and the
plan that leaves the burst live while backdating foothold/dwell/escalation.
"""

from __future__ import annotations

import importlib.util
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
MOD = REPO / "scripts" / "stage_attack_dwell.py"
APT29 = REPO / "scenarios" / "apt" / "apt29-linux-stealth-persistence.yml"


def _load():
    spec = importlib.util.spec_from_file_location("stage_attack_dwell", MOD)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


dwell = _load()

T0 = datetime(2026, 7, 15, 17, 0, 0, tzinfo=timezone.utc).timestamp()
FOOTHOLD = {"day_offset": 21, "jitter_h": 6}
DWELLCFG = {"day_offset": 14, "jitter_h": 48}


# ── stage_new_ts: deterministic, backdated, business-hours, never future ────


def test_stage_new_ts_is_deterministic():
    a = dwell.stage_new_ts("apt29", "T1059.004", "evt-1", "foothold", FOOTHOLD, T0)
    b = dwell.stage_new_ts("apt29", "T1059.004", "evt-1", "foothold", FOOTHOLD, T0)
    assert a == b  # idempotent: re-running DWELL=1 never reshuffles


def test_stage_new_ts_varies_by_event_and_phase():
    base = dwell.stage_new_ts("apt29", "T1059.004", "evt-1", "foothold", FOOTHOLD, T0)
    other_evt = dwell.stage_new_ts(
        "apt29", "T1059.004", "evt-2", "foothold", FOOTHOLD, T0
    )
    other_phase = dwell.stage_new_ts(
        "apt29", "T1059.004", "evt-1", "dwell", DWELLCFG, T0
    )
    assert base != other_evt and base != other_phase


def test_stage_new_ts_is_backdated_and_never_future():
    ts = dwell.stage_new_ts("apt29", "T1543.002", "evt-9", "foothold", FOOTHOLD, T0)
    assert ts <= T0  # capped: never in the future
    days_back = (T0 - ts) / 86400
    assert 18 <= days_back <= 24  # ~21d foothold (+/- weekend nudge)


def test_stage_new_ts_is_business_hours_and_weekday():
    for i in range(30):  # sample many events
        ts = dwell.stage_new_ts("apt29", "T1140", f"evt-{i}", "dwell", DWELLCFG, T0)
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        assert 8 <= dt.hour <= 17, dt
        assert dt.weekday() not in (5, 6), f"landed on a weekend: {dt}"


# ── phase_of_event: map a live timestamp to its kill-chain phase ────────────


def test_phase_of_event_maps_by_stage_window():
    stages = [
        {"phase": "foothold", "start": 100.0, "end": 200.0},
        {"phase": "escalation", "start": 200.0, "end": 300.0},
        {"phase": "burst", "start": 300.0, "end": 400.0},
    ]
    assert dwell.phase_of_event(150.0, stages) == "foothold"
    assert dwell.phase_of_event(250.0, stages) == "escalation"
    assert dwell.phase_of_event(350.0, stages) == "burst"
    # past the last window -> attributed to the last stage (shipping-lag tail)
    assert dwell.phase_of_event(999.0, stages) == "burst"
    assert dwell.phase_of_event(150.0, []) is None


# ── plan_dwell: backdate dwell phases, leave the burst live ─────────────────


def _events():
    # 3 events, one per stage window below
    return [
        {
            "id": "e-foot",
            "@timestamp": "2026-07-15T16:58:00Z",
            "technique": "T1059.004",
        },
        {"id": "e-esc", "@timestamp": "2026-07-15T16:59:00Z", "technique": "T1003.008"},
        {
            "id": "e-burst",
            "@timestamp": "2026-07-15T17:00:00Z",
            "technique": "T1048.003",
        },
    ]


def _stages():
    f = datetime(2026, 7, 15, 16, 58, 0, tzinfo=timezone.utc).timestamp()
    e = datetime(2026, 7, 15, 16, 59, 0, tzinfo=timezone.utc).timestamp()
    b = datetime(2026, 7, 15, 17, 0, 0, tzinfo=timezone.utc).timestamp()
    return [
        {"phase": "foothold", "start": f, "end": f + 30},
        {"phase": "escalation", "start": e, "end": e + 30},
        {"phase": "burst", "start": b, "end": b + 30},
    ]


def test_plan_dwell_backdates_dwell_phases_and_leaves_burst_live():
    tempo = dwell.load_tempo(APT29)
    plan = dwell.plan_dwell(_events(), _stages(), tempo, "apt29", T0)
    ids = {p["id"] for p in plan}
    assert ids == {"e-foot", "e-esc"}  # burst event omitted (stays live)
    for p in plan:
        new = datetime.fromisoformat(p["new_ts"].replace("Z", "+00:00")).timestamp()
        assert new < T0  # genuinely backdated
        assert p["copy_id"]  # stable copy id for idempotent reindex


def test_plan_dwell_is_idempotent():
    tempo = dwell.load_tempo(APT29)
    a = dwell.plan_dwell(_events(), _stages(), tempo, "apt29", T0)
    b = dwell.plan_dwell(_events(), _stages(), tempo, "apt29", T0)
    assert a == b


def test_step_windows_slices_by_phase_in_kill_chain_order():
    kc = [
        {"host": "linux", "phase": "foothold", "tool": "art", "technique": "T1"},
        {"host": "linux", "phase": "escalation", "tool": "art", "technique": "T2"},
        {"host": "linux", "phase": "burst", "tool": "art", "technique": "T3"},
        {"host": "linux", "phase": "foothold", "tool": "none-gap"},  # excluded
        {"host": "windows", "phase": "foothold", "tool": "art"},  # other host, excluded
    ]
    w = dwell.step_windows(kc, 100.0, 130.0, "linux")
    assert [x["phase"] for x in w] == ["foothold", "escalation", "burst"]
    assert w[0]["start"] == 100.0  # first slice starts at run start
    assert w[0]["end"] == 110.0  # equal thirds of the 30s window
    assert (
        w[-1]["end"] > 130.0
    )  # last slice extended past run end for the shipping-lag tail


def test_step_windows_empty_without_phased_steps():
    assert (
        dwell.step_windows([{"host": "linux", "tool": "art"}], 100.0, 130.0, "linux")
        == []
    )


def test_load_tempo_rejects_profile_without_tempo(tmp_path):
    import pytest

    bad = tmp_path / "no-tempo.yml"
    bad.write_text("name: x\nslug: x\n", encoding="utf-8")
    with pytest.raises(ValueError):
        dwell.load_tempo(bad)


# ── _ensure_baseline_index: baseline maps strings as keyword, not dynamic text ──
# Regression guard for the live-caught mapping conflict (process.args [keyword] in the
# data streams vs [text] in a dynamically-mapped baseline). Mock the ES session so this
# stays a pure offline unit test (no Docker / no live ES).


class _Resp:
    def __init__(self, status_code=200):
        self.status_code = status_code
        self.raised = False

    def raise_for_status(self):
        self.raised = True
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class _FakeSession:
    """Records head/put calls so a test can assert what mapping body was sent."""

    def __init__(self, head_status):
        self._head_status = head_status
        self.put_calls = []

    def head(self, url):
        return _Resp(self._head_status)

    def put(self, url, json=None, timeout=None):
        self.put_calls.append({"url": url, "json": json})
        return _Resp(200)


def test_ensure_baseline_index_skips_when_present():
    sess = _FakeSession(head_status=200)  # baseline already exists
    dwell._ensure_baseline_index(
        sess, "https://es", ".ds-auditbeat-x", "auditbeat-baseline"
    )
    assert sess.put_calls == []  # must not recreate / clobber an existing baseline


def test_ensure_baseline_index_maps_strings_keyword_not_text():
    sess = _FakeSession(head_status=404)  # baseline absent -> create it
    dwell._ensure_baseline_index(
        sess, "https://es", ".ds-auditbeat-x", "auditbeat-baseline"
    )
    assert len(sess.put_calls) == 1
    templates = sess.put_calls[0]["json"]["mappings"]["dynamic_templates"]
    by_type = {}
    for t in templates:
        ((name, cfg),) = t.items()
        by_type[name] = cfg["mapping"]["type"]
    # `message` -> match_only_text (as the data streams do); every other string -> keyword,
    # so ES|QL/Lucene hunts on process.args et al. don't hit the incompatible-types conflict.
    assert by_type["strings_keyword"] == "keyword"
    assert by_type["message_text"] == "match_only_text"


def test_ensure_baseline_index_raises_loudly_on_failure():
    import pytest

    class _FailPut(_FakeSession):
        def put(self, url, json=None, timeout=None):
            self.put_calls.append({"url": url, "json": json})
            return _Resp(400)  # e.g. total_fields.limit exceeded

    sess = _FailPut(head_status=404)
    # A mapping failure must raise BEFORE any reindex/delete, never silently degrade to text.
    with pytest.raises(RuntimeError):
        dwell._ensure_baseline_index(
            sess, "https://es", ".ds-auditbeat-x", "auditbeat-baseline"
        )


def test_baseline_index_maps_datastream_to_normal_index():
    # .ds-<beat>-<ver>-<date>-NNNNNN -> <beat>-baseline-YYYY.MM.DD (a NORMAL, backdatable
    # index that still matches the <beat>-* pattern the hunts/MCP profile).
    assert (
        dwell._baseline_index(
            ".ds-auditbeat-8.15.3-2026.07.18-000001", "2026-07-18T17:00:00Z"
        )
        == "auditbeat-baseline-2026.07.18"
    )
    assert (
        dwell._baseline_index(
            ".ds-filebeat-8.15.3-2026.07.18-000002", "2026-07-18T09:30:00Z"
        )
        == "filebeat-baseline-2026.07.18"
    )


def test_query_window_returns_id_index_source():
    class _Hits:
        def __init__(self, hits):
            self._hits = hits

        def raise_for_status(self):
            pass

        def json(self):
            return {"hits": {"hits": self._hits}}

    class _Sess:
        def __init__(self, hits):
            self._hits = hits
            self.posted = None

        def post(self, url, json=None, timeout=None):
            self.posted = {"url": url, "json": json}
            return _Hits(self._hits)

    sess = _Sess([{"_id": "a", "_index": ".ds-auditbeat-x", "_source": {"k": 1}}])
    out = dwell.query_window(
        sess, "https://es", "auditbeat-*", "2026-06-01", "2026-07-01"
    )
    assert out == [{"id": "a", "index": ".ds-auditbeat-x", "source": {"k": 1}}]
    # range query is bounded by the [since, until] window (never an unbounded scan)
    rng = sess.posted["json"]["query"]["range"]["@timestamp"]
    assert rng == {"gte": "2026-06-01", "lte": "2026-07-01"}


def test_stage_new_ts_nudges_weekend_to_friday():
    from datetime import timedelta

    cfg = {"day_offset": 0, "jitter_h": 0}  # no offset/jitter -> base day == t0's date
    for target_wd in (5, 6):  # a Saturday, then a Sunday
        d = datetime(2026, 7, 1, 12, 0, tzinfo=timezone.utc)
        while d.weekday() != target_wd:
            d = d + timedelta(days=1)
        new = dwell.stage_new_ts("apt29", "T1", "e", "foothold", cfg, d.timestamp())
        # weekend placements are nudged back to Friday (business-day realism)
        assert datetime.fromtimestamp(new, tz=timezone.utc).weekday() == 4


def test_plan_dwell_skips_unparseable_timestamp():
    events = [{"id": "bad", "@timestamp": "not-a-date", "technique": "T1"}]
    stages = [{"phase": "foothold", "start": 0.0, "end": 10.0}]
    tempo = {"phases": {"foothold": FOOTHOLD}}
    # an event whose @timestamp can't be parsed is skipped, never crashes the plan
    assert dwell.plan_dwell(events, stages, tempo, "apt29", T0) == []


# ── Codex review P1 (apply_plan:281): partial _bulk failure must not lose originals ──
# _bulk returns HTTP 200 even when individual index ops fail; raise_for_status() passes, yet
# the current delete removes EVERY plan id. An original whose backdated copy never landed is
# then permanently lost. Delete must be scoped to ids whose copy actually succeeded.


class _JsonResp(_Resp):
    def __init__(self, status_code, payload):
        super().__init__(status_code)
        self._payload = payload

    def json(self):
        return self._payload


class _BulkSession(_FakeSession):
    """head -> 200 (baseline exists); records the _delete_by_query id list; returns a
    caller-supplied _bulk items array (some may be failures)."""

    def __init__(self, bulk_items):
        super().__init__(head_status=200)
        self._bulk_items = bulk_items
        self.delete_ids = None

    def post(self, url, data=None, json=None, headers=None, timeout=None):
        if "_bulk" in url:
            return _JsonResp(200, {"errors": True, "items": self._bulk_items})
        if "_delete_by_query" in url:
            # body is now a bool filter: [{ids:…}, {term:{_index:…}}] (per-source-index scope)
            ids = [f for f in json["query"]["bool"]["filter"] if "ids" in f][0]
            self.delete_ids = ids["ids"]["values"]
            return _JsonResp(200, {"deleted": len(self.delete_ids)})
        return _JsonResp(200, {})


def test_apply_plan_keeps_original_whose_bulk_copy_failed():
    # apply_plan takes query_window's list and keys by (index, id) — an _id is unique only
    # within an index (codex #3 F3), so the source index is part of a document's identity.
    IDX = ".ds-auditbeat-8.15.3-2026.07.19-000001"
    events_by_id = [
        {"id": "a", "index": IDX, "source": {"@timestamp": "x"}},
        {"id": "b", "index": IDX, "source": {"@timestamp": "x"}},
    ]
    plan = [
        {"id": "a", "index": IDX, "copy_id": "ca", "new_ts": "2026-06-26T08:00:00Z"},
        {"id": "b", "index": IDX, "copy_id": "cb", "new_ts": "2026-06-26T08:00:00Z"},
    ]
    bulk_items = [
        {"index": {"status": 201}},  # copy of 'a' landed
        {
            "index": {"status": 400, "error": {"type": "mapper_parsing_exception"}}
        },  # copy of 'b' FAILED
    ]
    sess = _BulkSession(bulk_items)
    reindexed, _deleted = dwell.apply_plan(
        sess, "https://es", events_by_id, plan, "auditbeat-*", "2026-07-18T00:00:00Z"
    )
    assert reindexed == 1
    assert "b" not in (sess.delete_ids or []), (
        "original 'b' deleted though its copy failed — data loss"
    )
    assert "a" in (sess.delete_ids or [])


# ── Codex re-review P2 (_ensure_baseline_index:236): preserve ECS ip/wildcard types ──
# A blanket string->keyword mapping conflicts with the data streams' host.ip (ip) and
# process.command_line (wildcard), breaking field-aware hunts across auditbeat-*/winlogbeat-*.


def test_ensure_baseline_index_preserves_ip_and_wildcard_types():
    sess = _FakeSession(head_status=404)
    dwell._ensure_baseline_index(
        sess, "https://es", ".ds-auditbeat-x", "auditbeat-baseline"
    )
    templates = sess.put_calls[0]["json"]["mappings"]["dynamic_templates"]
    by_name = {name: cfg for t in templates for name, cfg in t.items()}
    # ip fields -> ip (not keyword); command_line -> wildcard; message -> text; rest -> keyword
    assert by_name["ip_fields"]["path_match"] == "*.ip"
    assert by_name["ip_fields"]["mapping"]["type"] == "ip"
    assert by_name["command_line_wildcard"]["path_match"] == "*.command_line"
    assert by_name["command_line_wildcard"]["mapping"]["type"] == "wildcard"
    assert by_name["message_text"]["mapping"]["type"] == "match_only_text"
    assert by_name["strings_keyword"]["mapping"]["type"] == "keyword"
    # order matters: the specific templates must precede the keyword catch-all
    order = [next(iter(t)) for t in templates]
    assert order.index("ip_fields") < order.index("strings_keyword")
    assert order.index("command_line_wildcard") < order.index("strings_keyword")


# ── #3 (review round 2): resolve_attack_window — tight box-side window with SAFE fallback ──
_T0 = datetime(2026, 7, 19, 19, 35, 0, tzinfo=timezone.utc).timestamp()
_MS, _ME = (
    "2026-07-19T19:30:00Z",
    "2026-07-19T19:40:00Z",
)  # a wide manifest window (incl. scrub)


def test_resolve_attack_window_falls_back_when_no_box_times():
    # THE no-regression guarantee: no box-side times -> the manifest window UNCHANGED.
    assert dwell.resolve_attack_window(_MS, _ME, "", "", _T0) == (_MS, _ME)
    assert dwell.resolve_attack_window(_MS, _ME, None, None, _T0) == (_MS, _ME)


def test_resolve_attack_window_falls_back_on_malformed_times():
    assert dwell.resolve_attack_window(_MS, _ME, "garbage", "19:40:00Z", _T0) == (
        _MS,
        _ME,
    )
    assert dwell.resolve_attack_window(_MS, _ME, "19:34:20Z", "not-a-time", _T0) == (
        _MS,
        _ME,
    )


def test_resolve_attack_window_falls_back_on_absurd_span():
    # a parse glitch producing a >6h window must fall back (never backdate a giant window)
    assert dwell.resolve_attack_window(_MS, _ME, "01:00:00Z", "19:34:00Z", _T0) == (
        _MS,
        _ME,
    )


def test_resolve_attack_window_uses_tight_box_window():
    # default (no tail buffer): the window is exactly [start, complete] so equal-slicing spreads
    # the steps across the ACTUAL attack, not a buffer-inflated window that collapses them to slice 0.
    s, e = dwell.resolve_attack_window(_MS, _ME, "19:34:20Z", "19:34:26Z", _T0)
    assert (s, e) != (_MS, _ME)  # tightened, not the manifest window
    assert (
        dwell.ing._parse_iso_epoch(s)
        == datetime(2026, 7, 19, 19, 34, 20, tzinfo=timezone.utc).timestamp()
    )
    assert (
        dwell.ing._parse_iso_epoch(e)
        == datetime(2026, 7, 19, 19, 34, 26, tzinfo=timezone.utc).timestamp()
    )  # = complete, no buffer
    assert (
        dwell.ing._parse_iso_epoch(e) - dwell.ing._parse_iso_epoch(s) < 60
    )  # ~6s tight vs 10-min manifest


def test_resolve_attack_window_handles_midnight_wrap():
    t0 = datetime(
        2026, 7, 20, 0, 1, 0, tzinfo=timezone.utc
    ).timestamp()  # just past midnight UTC
    s, e = dwell.resolve_attack_window(
        "2026-07-19T00:00:00Z",
        "2026-07-20T00:05:00Z",
        "23:59:50Z",
        "00:00:10Z",
        t0,
        tail_buffer_sec=0,
    )
    assert (
        dwell.ing._parse_iso_epoch(s)
        == datetime(2026, 7, 19, 23, 59, 50, tzinfo=timezone.utc).timestamp()
    )
    assert (
        dwell.ing._parse_iso_epoch(e)
        == datetime(2026, 7, 20, 0, 0, 10, tzinfo=timezone.utc).timestamp()
    )


# ══════════════════════════════════════════════════════════════════════════════
# Codex review round 3 — RED tests. Each asserts the CORRECT behaviour; all four
# fail against the current implementation. See docs review notes for severities.
# ══════════════════════════════════════════════════════════════════════════════


# ── [F4 / P1] query_window silently truncates at the 10k max_result_window ─────
# `size: 10000` is exactly ES's default index.max_result_window, so a window with
# more hits does NOT error — it returns one page. The surplus dwell-phase docs stay
# live at T0 while a success manifest is still written: a half-staged campaign.


class _CountedHits:
    def __init__(self, hits, total):
        self._hits, self._total = hits, total

    def raise_for_status(self):
        pass

    def json(self):
        return {
            "hits": {
                "total": {"value": self._total, "relation": "eq"},
                "hits": self._hits,
            }
        }


class _CappedSession:
    """A PIT-capable fake holding `total` docs, served `page` at a time via search_after."""

    def __init__(self, total, page=5000):
        self._total, self._page = total, page
        self.searches = []
        self.pit_opened = self.pit_closed = 0

    def post(self, url, json=None, data=None, headers=None, timeout=None):
        if "_pit" in url:
            self.pit_opened += 1
            return _JsonResp(200, {"id": "pit-abc"})
        self.searches.append(json)
        after = (json or {}).get("search_after")
        start = after[1] if after else 0  # tiebreaker doubles as the cursor
        end = min(start + self._page, self._total)
        page = [
            {
                "_id": f"e{i}",
                "_index": ".ds-auditbeat-8.15.3-2026.07.19-000001",
                "_source": {"@timestamp": "2026-07-19T21:00:00Z"},
                "sort": ["2026-07-19T21:00:00Z", i + 1],
            }
            for i in range(start, end)
        ]
        return _CountedHits(page, self._total)

    def delete(self, url, json=None, timeout=None):
        self.pit_closed += 1
        return _JsonResp(200, {"succeeded": True})


def test_query_window_does_not_silently_truncate_over_cap():
    sess = _CappedSession(total=12000)
    # A 12k-document attack window must NOT come back as a silent 10k page. Either
    # paginate to completeness or fail loudly — a partially staged campaign timeline
    # is worse than a refused one (cf. _ensure_baseline_index's raise_for_status).
    # NB: no pytest.raises wrapper — that would swallow this test's own assert and
    # pass tautologically. Raising is an accepted fix and returns early below.
    try:
        out = dwell.query_window(
            sess,
            "https://es",
            "auditbeat-*",
            "2026-07-19T21:00:00Z",
            "2026-07-19T21:02:00Z",
        )
    except Exception:
        return  # failed loudly — acceptable
    assert len(out) == 12000, (
        f"silently truncated to {len(out)} of 12000 docs: the surplus stays live at T0 "
        "while a success manifest is still written"
    )


def test_query_window_reports_total_hits_for_truncation_guard():
    # The guard needs hits.total — assert it is actually read, not discarded.
    sess = _CappedSession(total=12000)
    try:
        dwell.query_window(sess, "https://es", "auditbeat-*", "a", "b")
    except Exception:
        pass
    assert sess.searches, "no search issued"
    assert sess.searches[0].get("track_total_hits") is True, (
        "search does not request track_total_hits, so over-cap truncation cannot be detected"
    )


# ── [F3 / P3] events keyed by _id alone collapse across the index wildcard ─────
# ES _id is unique per index, not across `auditbeat-*,filebeat-*`. Two docs sharing
# an _id collapse to one source; the surviving copy is written once while BOTH
# originals are removed by the wildcard-scoped ids delete. Unreachable with Beats'
# auto-generated ids (no fingerprint processor in provisioning/), but unsound.


class _PerIndexBulkSession(_FakeSession):
    """Records bulk targets and every _delete_by_query (url + body) issued."""

    def __init__(self):
        super().__init__(head_status=200)
        self.bulk_docs = []
        self.deletes = []

    def post(self, url, data=None, json=None, headers=None, timeout=None):
        if "_bulk" in url:
            lines = [ln for ln in (data or "").split("\n") if ln.strip()]
            n = 0
            for i in range(0, len(lines), 2):
                meta = __import__("json").loads(lines[i])
                self.bulk_docs.append(meta["index"])
                n += 1
            return _JsonResp(
                200,
                {
                    "errors": False,
                    "items": [{"index": {"status": 201}} for _ in range(n)],
                },
            )
        if "_delete_by_query" in url:
            self.deletes.append({"url": url, "body": json})
            return _JsonResp(200, {"deleted": 1})
        return _JsonResp(200, {})


def test_apply_plan_distinguishes_same_id_in_different_indices():
    events = [
        {
            "id": "dup",
            "index": ".ds-auditbeat-8.15.3-2026.07.19-000001",
            "source": {"@timestamp": "2026-07-19T21:00:00Z"},
        },
        {
            "id": "dup",
            "index": ".ds-filebeat-8.15.3-2026.07.19-000001",
            "source": {"@timestamp": "2026-07-19T21:00:00Z"},
        },
    ]
    plan = [
        {
            "id": "dup",
            "index": events[0]["index"],
            "copy_id": "c-audit",
            "new_ts": "2026-06-28T08:00:00Z",
        },
        {
            "id": "dup",
            "index": events[1]["index"],
            "copy_id": "c-file",
            "new_ts": "2026-06-28T08:00:00Z",
        },
    ]
    sess = _PerIndexBulkSession()
    reindexed, _ = dwell.apply_plan(
        sess,
        "https://es",
        events,
        plan,
        "auditbeat-*,filebeat-*",
        "2026-07-19T21:30:00Z",
    )
    # Both documents are distinct telemetry and must both survive the move.
    assert reindexed == 2, (
        f"only {reindexed} of 2 same-id docs copied — one source was overwritten"
    )
    dests = {d["_index"] for d in sess.bulk_docs}
    assert dests == {"auditbeat-baseline-2026.07.19", "filebeat-baseline-2026.07.19"}
    # The delete stays on the data-stream wildcard (writing to a backing index directly is
    # rejected by ES); correctness comes from constraining it with the `_index` metadata term,
    # so a same-id doc in a sibling beat is never collaterally deleted.
    assert sess.deletes, "no delete issued"
    for d in sess.deletes:
        filters = d["body"]["query"]["bool"]["filter"]
        terms = [f["term"]["_index"] for f in filters if "term" in f]
        assert terms and terms[0].startswith(".ds-"), (
            f"delete_by_query not scoped to a source index ({d['body']}) — "
            "deletes originals that were never copied"
        )


# ── [F2 / P2] KNOWN LIMITATION guard: dwelled copies carry no run discriminator ─
# Tracked follow-up since codex round 2 ("[P1 #2] scope dwell to attack-owned events",
# commit 58eb071). NOT fixed by tagging documents: scrub_attack_telemetry.py exists to
# delete the harness layer that "screams synthetic and would make a fresh investigation
# session dismiss the whole dataset as fake", so a crowdsentinel.run_id stamped on every
# dwelled doc would reintroduce exactly the tell the scrub removes. Any real fix must be
# invisible in _source (index-level isolation). This guard pins the current contract so
# the limitation cannot be forgotten, and fails loudly if someone adds a per-doc tell.


def test_dwelled_copies_carry_no_synthetic_tell_in_source():
    import json as _json

    IDX = ".ds-auditbeat-8.15.3-2026.07.19-000001"
    events = [
        {
            "id": "a",
            "index": IDX,
            "source": {
                "@timestamp": "2026-07-19T21:00:00Z",
                "process": {"name": "bash"},
            },
        }
    ]
    plan = [
        {"id": "a", "index": IDX, "copy_id": "ca", "new_ts": "2026-06-28T08:00:00Z"}
    ]

    class _Rec(_PerIndexBulkSession):
        def __init__(self):
            super().__init__()
            self.sources = []

        def post(self, url, data=None, json=None, headers=None, timeout=None):
            if "_bulk" in url:
                lines = [ln for ln in (data or "").split("\n") if ln.strip()]
                for i in range(1, len(lines), 2):
                    self.sources.append(_json.loads(lines[i]))
            return super().post(
                url, data=data, json=json, headers=headers, timeout=timeout
            )

    sess = _Rec()
    dwell.apply_plan(
        sess, "https://es", events, plan, "auditbeat-*", "2026-07-19T21:30:00Z"
    )
    doc = sess.sources[0]
    # Only @timestamp may differ from the original: the copy must be indistinguishable
    # from genuine telemetry to an investigator (that is the whole point of the scrub).
    assert set(doc) == set(events[0]["source"]), (
        f"dwelled copy gained field(s) {set(doc) - set(events[0]['source'])} — a synthetic "
        "tell the scrub is designed to remove; scope coverage by INDEX, not by a doc tag"
    )
    assert doc["@timestamp"] == "2026-06-28T08:00:00Z"


def test_dwell_manifest_window_is_wider_than_the_run_and_unscoped():
    # Pins the known false-positive surface: the dwell manifest widens coverage to
    # dwell_days+2 with no run discriminator, so a second run against the SAME live range
    # can be credited with run 1's detections. Documented, not yet fixed.
    tempo = dwell.load_tempo(APT29)
    assert int(tempo.get("dwell_days", 21)) >= 7, (
        "dwell_days shrank — re-check whether the widened coverage window still needs "
        "run isolation (coverage.sh:138-140)"
    )


# ── [F1 / P2] KNOWN LIMITATION guard: equal slices vs unequal ART step durations ─
# Tracked follow-up since codex round 2 ("[P1 #3] full precision", commit 58eb071) and
# self-documented in step_windows ("Durations are assumed equal (a documented
# approximation)"). The correct input is the --stages sidecar (implemented at :384) fed by
# per-step box-side marks — blocked because SSM caps inline command output (range.sh:648),
# which is precisely why the truncation-robust `run starting/complete` pair was chosen.
# These guards pin the approximation and prove the sidecar path still overrides it.


def _kc(*phases):
    return [
        {"host": "linux", "tool": "art", "phase": p, "technique": f"T{i}"}
        for i, p in enumerate(phases)
    ]


def test_step_windows_are_equal_slices_a_documented_approximation():
    kc = _kc("foothold", "dwell", "dwell", "burst")
    w = dwell.step_windows(kc, 0.0, 100.0, "linux")
    widths = [
        round(x["end"] - x["start"], 6) for x in w[:-1]
    ]  # last slice has the +1h lag tail
    assert widths == [25.0, 25.0, 25.0], (
        "step_windows no longer slices equally — if real per-step durations are now available, "
        "wire --stages through range.sh:690 and delete this guard"
    )
    # The consequence, pinned: a step that really ran 90% of the window is misphased.
    assert dwell.phase_of_event(80.0, w) == "burst"


def test_stage_sidecar_overrides_the_equal_slice_approximation():
    # The fix path exists and works — it is simply not fed yet. plan_dwell honours real
    # per-stage windows, phasing t=80 as foothold where equal slices say burst.
    real_stages = [
        {"phase": "foothold", "start": 0.0, "end": 90.0},
        {"phase": "dwell", "start": 90.0, "end": 94.0},
        {"phase": "burst", "start": 94.0, "end": 3700.0},
    ]
    ev = [
        {
            "id": "e1",
            "index": "i",
            "@timestamp": dwell.ing._epoch_to_iso(80.0),
            "technique": "T0",
        }
    ]
    tempo = {"phases": {"foothold": FOOTHOLD, "dwell": DWELLCFG}}
    p_real = dwell.plan_dwell(ev, real_stages, tempo, "apt29", T0)
    p_equal = dwell.plan_dwell(
        ev,
        dwell.step_windows(
            _kc("foothold", "dwell", "dwell", "burst"), 0.0, 100.0, "linux"
        ),
        tempo,
        "apt29",
        T0,
    )
    assert p_real and p_real[0]["phase"] == "foothold"
    assert p_equal == [], (
        "equal slices phase t=80 as burst, which plan_dwell leaves live"
    )
