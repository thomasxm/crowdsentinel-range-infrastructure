#!/usr/bin/env python3
"""Tier-3 dwell staging — give the LIVE attack burst realistic campaign dwell time.

`make attack` fires the whole kill-chain in ~2 minutes, so the SIEM shows one tight burst
ending "moments ago". Real intrusions have DEPTH: a quiet foothold weeks ago, sparse dwell,
an escalation, then the hands-on-keyboard burst now. This module computes — DETERMINISTICALLY
— where each live event should sit on the campaign timeline, from the profile's `tempo` block.

It reuses the seeded-rebase machinery proven in ingest_security_datasets.py (Tier 1). The pure
planning (event -> phase -> backdated @timestamp) is unit-tested offline; applying the plan to
Elasticsearch (reindex the backdated phase-slices into a normal `*-baseline-*` index, then
delete the live originals so nothing is doubled — design §5.4) runs against the live range via
`make attack APT=<slug> DWELL=1` (proven live: apt29 -> 721 events spread across weeks, burst
left live, no doubling). Phases are derived from the manifest's per-step order over the run
window (equal time-slices — a documented approximation of exact per-step timing).

Design: docs/plans/2026-07-18-apt-profile-emulation-design.md §5.

  # offline: print the reindex plan for a run without touching ES
  stage_attack_dwell.py --manifest scenarios/apt/apt29-*.yml \
      --stages .runs/attack-linux-stages.json --anchor 2026-07-18T17:00:00Z --plan
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

# Reuse the Tier-1 rebase helpers (anchor resolution + ISO<->epoch) rather than re-deriving.
_ING = Path(__file__).resolve().parent / "ingest_security_datasets.py"
_spec = importlib.util.spec_from_file_location("ingest_security_datasets", _ING)
ing = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ing)

# Only these phases are BACKDATED into the baseline index; the burst stays LIVE at T0 so the
# timeline reads "quiet foothold weeks ago -> escalation last week -> hands-on-keyboard now".
DWELL_PHASES = ("foothold", "dwell", "escalation")
BURST_PHASE = "burst"


def load_tempo(manifest_path: str | Path) -> dict:
    """Return the profile's tempo block ({dwell_days, phases:{phase:{day_offset,jitter_h}}})."""
    data = yaml.safe_load(Path(manifest_path).read_text(encoding="utf-8")) or {}
    tempo = data.get("tempo") or {}
    if not tempo.get("phases"):
        raise ValueError(
            f"{manifest_path}: no tempo.phases — profile cannot be dwell-staged"
        )
    return tempo


def phase_of_event(ts_epoch: float, stages: list[dict]) -> str | None:
    """Map a live event's @timestamp to the kill-chain phase whose stage window contains it.

    `stages` is the on-box sidecar: [{phase, start, end}] in epoch seconds, one per fired
    step. An event on a boundary is attributed to the FIRST containing stage; an event past
    every stage (Beats shipping lag) falls to the last stage's phase.
    """
    if not stages:
        return None
    for st in stages:
        if st["start"] <= ts_epoch <= st["end"]:
            return st.get("phase")
    # after the last stage window -> attribute to the last stage (lag tail)
    return max(stages, key=lambda s: s["end"]).get("phase")


def stage_new_ts(
    slug: str,
    technique: str,
    orig_id: str,
    phase: str,
    phase_cfg: dict,
    t0_epoch: float,
) -> float:
    """Deterministic backdated @timestamp for one event of `phase`.

    Pure function of (slug, technique, orig_id, phase, phase_cfg, t0): re-running DWELL=1
    produces byte-identical timestamps (idempotent, matches Tier-1's stable-_id contract).
    Placement: T0 - day_offset days (+/- floor(jitter_h/24) days, seeded), nudged off
    weekends, at a seeded 08:00-17:59 business-hours time, capped so nothing lands after T0.
    """
    h = int(
        hashlib.sha256(f"{slug}|{technique}|{orig_id}|{phase}".encode()).hexdigest(), 16
    )
    day_offset = int(phase_cfg.get("day_offset", 0))
    jitter_days = int(float(phase_cfg.get("jitter_h", 0)) // 24)
    t0 = datetime.fromtimestamp(t0_epoch, tz=timezone.utc)
    day = (t0 - timedelta(days=day_offset)).date()
    if jitter_days:
        day = day + timedelta(days=(h % (2 * jitter_days + 1)) - jitter_days)
    weekday = day.weekday()  # Mon=0 .. Sun=6
    if weekday == 5:  # Saturday -> Friday
        day = day - timedelta(days=1)
    elif weekday == 6:  # Sunday -> Friday
        day = day - timedelta(days=2)
    hour = 8 + (h >> 8) % 10  # 08:00-17:59
    minute = (h >> 16) % 60
    second = (h >> 24) % 60
    new = datetime(
        day.year, day.month, day.day, hour, minute, second, tzinfo=timezone.utc
    ).timestamp()
    return min(new, t0_epoch)  # never place an event in the future


def plan_dwell(
    events: list[dict], stages: list[dict], tempo: dict, slug: str, t0_epoch: float
) -> list[dict]:
    """Build the reindex plan: for each live event in a DWELL phase, the backdated @timestamp
    (and a stable copy _id). Burst-phase events are OMITTED — they stay live at T0.

    Each event dict needs: id, @timestamp (ISO), technique (for the seed). Returns
    [{id, copy_id, technique, phase, old_ts, new_ts}] — pure, no ES.
    """
    phases_cfg = tempo.get("phases", {})
    plan: list[dict] = []
    for ev in events:
        ts = ing._parse_iso_epoch(ev.get("@timestamp", ""))
        if ts is None:
            continue
        phase = phase_of_event(ts, stages)
        if phase not in DWELL_PHASES or phase not in phases_cfg:
            continue  # burst / unknown phase -> leave live
        new_epoch = stage_new_ts(
            slug, ev.get("technique", ""), ev["id"], phase, phases_cfg[phase], t0_epoch
        )
        # An ES _id is unique per INDEX, not across the `auditbeat-*,filebeat-*` wildcard, so
        # the source index is part of a document's identity here (codex #3 F3): it keys the
        # copy, seeds the copy id, and scopes the delete of the original.
        src_index = ev.get("index", "")
        plan.append(
            {
                "id": ev["id"],
                "index": src_index,
                # stable copy id so re-running DWELL=1 overwrites, never duplicates (§5.3)
                "copy_id": hashlib.sha256(
                    f"{src_index}|{ev['id']}|{phase}".encode()
                ).hexdigest(),
                "technique": ev.get("technique", ""),
                "phase": phase,
                "old_ts": ev.get("@timestamp"),
                "new_ts": ing._epoch_to_iso(new_epoch),
            }
        )
    return plan


# ── Deriving phases WITHOUT an on-box sidecar ──────────────────────────────
def step_windows(
    kill_chain: list, run_start_epoch: float, run_end_epoch: float, host: str
) -> list[dict]:
    """Contiguous equal time-slices over the run window, one per EXECUTABLE step (kill-chain
    order), each tagged with the step's phase. This replaces an on-box stage sidecar: the attack
    runs its steps in order across a ~2-minute window, so slice i approximates step i. Durations
    are assumed equal (a documented approximation); the last slice is extended past run_end to
    catch Beats shipping-lag events.
    """
    steps = [
        s
        for s in (kill_chain or [])
        if s.get("tool", "art") != "none-gap"
        and not s.get("gated")
        and s.get("host") == host
        and s.get("phase")
    ]
    if not steps:
        return []
    span = max(run_end_epoch - run_start_epoch, 1e-6)
    n = len(steps)
    windows = [
        {
            "phase": s["phase"],
            "start": run_start_epoch + span * i / n,
            "end": run_start_epoch + span * (i + 1) / n,
        }
        for i, s in enumerate(steps)
    ]
    windows[-1]["end"] = run_end_epoch + 3600  # lag tail
    return windows


# ── Elasticsearch apply (reindex backdated slices, delete live originals — §5.4) ──
def _es_session(es_pass: str, verify: bool = False):
    import requests  # local: only the --apply path needs it

    s = requests.Session()
    s.verify = verify
    s.auth = ("elastic", es_pass)
    return s


def _baseline_index(src_index: str, t0_iso: str) -> str:
    """.ds-auditbeat-8.15.3-2026.07.18-000001 -> auditbeat-baseline-2026.07.18 — a NORMAL index
    (@timestamp is backdatable, unlike a data stream's partition key) that still matches the
    `auditbeat-*` pattern the MCP/hunts profile, so dwelled events are hunted like live ones."""
    beat = src_index.split("ds-")[-1].split("-")[0]
    return f"{beat}-baseline-{t0_iso[:10].replace('-', '.')}"


class DwellWindowTooLarge(RuntimeError):
    """The attack window holds more documents than DWELL will stage in one run."""


def query_window(
    sess, es_url, indices, since_iso, until_iso, page=5000, max_docs=200_000
) -> list[dict]:
    """Return [{id, index, source}] (full _source, for reindex) for EVERY doc in
    [since, until] — paginated.

    A single `size: 10000` search is exactly ES's default `index.max_result_window`, so it
    does NOT error on a busier window: it silently returns one page (codex #3 F4). auditd is
    chatty enough that an execve-heavy kill-chain clears 10k, and the surplus dwell-phase
    events then stay live at T0 while a success manifest is still written — a half-staged
    campaign timeline, which is worse than no staging at all.

    Page with a point-in-time + `search_after` so the set is complete and consistent even
    while Beats keep shipping into the live indices, and refuse loudly past `max_docs`
    rather than stage a partial campaign.
    """
    pit = sess.post(f"{es_url}/{indices}/_pit?keep_alive=2m", timeout=60)
    pit.raise_for_status()
    pit_id = pit.json().get("id")
    out: list[dict] = []
    try:
        after = None
        while True:
            body = {
                "size": page,
                "query": {
                    "range": {"@timestamp": {"gte": since_iso, "lte": until_iso}}
                },
                "pit": {"id": pit_id, "keep_alive": "2m"},
                # `_shard_doc` is the PIT-only stable tiebreaker: a total order, so no doc is
                # returned twice or skipped across pages.
                "sort": [{"@timestamp": "asc"}, {"_shard_doc": "asc"}],
                "track_total_hits": True,
            }
            if after is not None:
                body["search_after"] = after
            r = sess.post(f"{es_url}/_search", json=body, timeout=90)
            r.raise_for_status()
            payload = r.json()
            hits = payload.get("hits", {}).get("hits", [])
            total = payload.get("hits", {}).get("total", {}).get("value", 0)
            if total > max_docs:
                raise DwellWindowTooLarge(
                    f"attack window holds {total} documents (> max_docs={max_docs}); "
                    "refusing to stage a partial campaign — narrow the window or raise the cap"
                )
            if not hits:
                break
            out.extend(
                {"id": h["_id"], "index": h["_index"], "source": h.get("_source", {})}
                for h in hits
            )
            after = hits[-1].get("sort")
            if after is None or len(hits) < page:
                break
    finally:
        # Best-effort: a leaked PIT expires on its own keep_alive, and failing to close one
        # must never mask the real error from the loop above.
        try:
            sess.delete(f"{es_url}/_pit", json={"id": pit_id}, timeout=30)
        except Exception:  # noqa: BLE001 - cleanup only
            pass
    return out


def _ensure_baseline_index(sess, es_url, src_index, dest):
    """Create `dest` (if absent) with field types matching the data streams, so ES|QL/Lucene
    hunts across `auditbeat-*` don't hit the "incompatible types" conflict (live-caught by the
    CrowdSentinel MCP investigation — a dynamic `text` baseline breaks hunts on `process.args`).

    Copying the full source mapping is infeasible (Beats' ECS mapping has >5000 fields, exceeding
    total_fields.limit). Instead, dynamic-map to ECS CONVENTION: `message` as match_only_text (as
    the data streams do) and every other string as `keyword` — matching the data streams for the
    fields the dwelled docs carry, with no field-count blowup. `src_index` unused (kept for the
    call site); raise_for_status so a failure is loud, never silently degraded to text."""
    if sess.head(f"{es_url}/{dest}").status_code == 200:
        return
    body = {
        "mappings": {
            # Order matters (first match wins). `message` -> text as the data streams do; the ECS
            # non-keyword string fields (`*.ip` -> ip, `*.command_line` -> wildcard) must keep
            # their real type or a hunt on host.ip/process.command_line across `auditbeat-*` hits
            # incompatible-types (baseline keyword vs data-stream ip/wildcard). Everything else
            # (process.args et al., which ARE keyword in ECS) falls through to the keyword rule.
            "dynamic_templates": [
                {
                    "message_text": {
                        "path_match": "message",
                        "mapping": {"type": "match_only_text"},
                    }
                },
                {
                    "ip_fields": {
                        "path_match": "*.ip",
                        "match_mapping_type": "string",
                        "mapping": {"type": "ip"},
                    }
                },
                {
                    "command_line_wildcard": {
                        "path_match": "*.command_line",
                        "match_mapping_type": "string",
                        "mapping": {"type": "wildcard"},
                    }
                },
                {
                    "strings_keyword": {
                        "match_mapping_type": "string",
                        "mapping": {"type": "keyword", "ignore_above": 1024},
                    }
                },
            ]
        }
    }
    r = sess.put(f"{es_url}/{dest}", json=body, timeout=60)
    r.raise_for_status()


def apply_plan(
    sess, es_url, events, plan, indices, t0_iso, batch=1000
) -> tuple[int, int]:
    """Reindex each planned doc into its beat's `*-baseline-*` index with the backdated @timestamp
    and a stable _id (idempotent), then DELETE the live originals from their data streams — else
    the foothold slice exists twice (§5.4 bug #2). Returns (reindexed, deleted).

    `events` is the list from query_window, keyed here by (index, id): an ES _id is unique only
    within an index, so keying by id alone collapsed two same-id docs from different beats onto
    one source — writing a single copy while the wildcard-scoped ids-delete removed BOTH
    originals (codex #3 F3).

    The bulk body is chunked at `batch` docs. query_window now returns complete (paginated)
    results, so a busy window that previously truncated at 10k could otherwise build one
    multi-hundred-MB `_bulk` request and be rejected outright by http.max_content_length —
    trading silent truncation for a hard failure (codex #3 F4, downstream).
    """
    events_by_key = {(e["index"], e["id"]): e for e in events}
    ensured: set[str] = set()
    ok_keys: list[tuple[str, str]] = []

    def _flush(ndjson: list[str], keys: list[tuple[str, str]]) -> None:
        """POST one bulk chunk; record only the copies that actually landed."""
        if not ndjson:
            return
        r = sess.post(
            f"{es_url}/_bulk?refresh=true",
            data="\n".join(ndjson) + "\n",
            headers={"Content-Type": "application/x-ndjson"},
            timeout=180,
        )
        r.raise_for_status()
        items = r.json().get("items", [])
        for key, it in zip(keys, items):
            if it.get("index", {}).get("status") in (200, 201):
                ok_keys.append(key)

    ndjson: list[str] = []
    keys: list[
        tuple[str, str]
    ] = []  # (index, id), in the order copies enter the bulk body
    for p in plan:
        key = (p.get("index", ""), p["id"])
        ev = events_by_key.get(key)
        if not ev:
            continue
        dest = _baseline_index(ev["index"], t0_iso)
        if dest not in ensured:
            _ensure_baseline_index(sess, es_url, ev["index"], dest)
            ensured.add(dest)
        src = {**ev["source"], "@timestamp": p["new_ts"]}
        ndjson.append(json.dumps({"index": {"_index": dest, "_id": p["copy_id"]}}))
        ndjson.append(json.dumps(src))
        keys.append(key)
        # `_bulk` returns HTTP 200 even when individual items fail, so raise_for_status() is not
        # enough: DELETE only the originals whose backdated copy actually landed (item status
        # 200/201), or a mapping/document rejection would permanently lose that attack telemetry.
        if len(keys) >= batch:
            _flush(ndjson, keys)
            ndjson, keys = [], []
    _flush(ndjson, keys)

    reindexed = len(ok_keys)
    deleted = 0
    by_index: dict[str, list[str]] = {}
    for src_index, doc_id in ok_keys:
        by_index.setdefault(src_index, []).append(doc_id)
    for src_index, ids in by_index.items():
        # Keep the request against the data-stream wildcard (writes to a backing index directly
        # are rejected) but constrain it with the `_index` metadata term, so an id that also
        # exists in a sibling beat's index is never collaterally deleted.
        r = sess.post(
            f"{es_url}/{indices}/_delete_by_query?refresh=true&conflicts=proceed",
            json={
                "query": {
                    "bool": {
                        "filter": [
                            {"ids": {"values": ids}},
                            {"term": {"_index": src_index}},
                        ]
                    }
                }
            },
            timeout=180,
        )
        r.raise_for_status()
        deleted += r.json().get("deleted", 0)
    return reindexed, deleted


_HHMMSS_RE = re.compile(r"^(\d{2}):(\d{2}):(\d{2})Z?$")


def resolve_attack_window(
    manifest_start,
    manifest_end,
    atk_start_time,
    atk_end_time,
    t0_epoch,
    tail_buffer_sec: int = 0,
) -> tuple:
    """Return the (start_iso, end_iso) window DWELL should phase-slice over.

    Prefer the ACTUAL box-side kill-chain window: the runner logs `starting (HH:MM:SSZ)` and
    `complete (HH:MM:SSZ)`, which (unlike the manifest window) exclude tf/S3/SSM-wait and the
    post-run scrub, so step_windows assigns phases correctly. Reconstruct full timestamps against
    T0's UTC date (midnight-wrap aware). No tail buffer by default: the kill-chain is short, so
    any buffer would push all steps into the first equal-slice; step_windows already extends its
    LAST slice by +1h for shipping lag, and events past the tight window map to burst (stay live).

    Falls back to (manifest_start, manifest_end) UNCHANGED on ANY missing/malformed/implausible
    input — so with no box-side times (default, and every pre-existing caller) DWELL behaves
    exactly as before. Safe fallback: never break DWELL, never widen it wrongly.
    """
    if not atk_start_time or not atk_end_time:
        return manifest_start, manifest_end
    ms = _HHMMSS_RE.match(str(atk_start_time).strip())
    me = _HHMMSS_RE.match(str(atk_end_time).strip())
    if not ms or not me:
        return manifest_start, manifest_end
    try:
        d = datetime.fromtimestamp(t0_epoch, tz=timezone.utc).date()
        sh, smin, ssec = (int(x) for x in ms.groups())
        eh, emin, esec = (int(x) for x in me.groups())
        start = datetime(d.year, d.month, d.day, sh, smin, ssec, tzinfo=timezone.utc)
        end = datetime(d.year, d.month, d.day, eh, emin, esec, tzinfo=timezone.utc)
        if end < start:  # attack spanned midnight UTC
            end += timedelta(days=1)
        # the attack completed at/just before T0; if reconstruction lands in the future, the run
        # was the previous UTC day (T0 rolled past midnight)
        if start.timestamp() > t0_epoch + 60:
            start -= timedelta(days=1)
            end -= timedelta(days=1)
        end += timedelta(seconds=tail_buffer_sec)
        span = end.timestamp() - start.timestamp()
        if (
            span <= 0 or span > 6 * 3600
        ):  # a parse glitch must not backdate a giant window
            return manifest_start, manifest_end
        return ing._epoch_to_iso(start.timestamp()), ing._epoch_to_iso(end.timestamp())
    except (ValueError, OverflowError, OSError):
        return manifest_start, manifest_end


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DWELL=1 dwell staging (design §5).")
    ap.add_argument(
        "--manifest", required=True, help="APT profile manifest (tempo + phases)"
    )
    ap.add_argument("--host", default="linux", help="linux|windows")
    ap.add_argument(
        "--anchor",
        default="",
        help="T0 (ISO8601|now); default = .runs/attack-*.json end",
    )
    ap.add_argument(
        "--runs-dir", default=str(Path(__file__).resolve().parent.parent / ".runs")
    )
    ap.add_argument(
        "--stages", help="on-box stage sidecar JSON; else derived from the manifest"
    )
    ap.add_argument("--events", help="events JSON (plan mode; omit to read stdin)")
    ap.add_argument(
        "--apply", action="store_true", help="APPLY to Elasticsearch (reindex + delete)"
    )
    ap.add_argument("--es-url", default="https://localhost:19200")
    ap.add_argument("--es-pass", default=os.environ.get("ES_PASS", ""))
    ap.add_argument(
        "--indices",
        default="",
        help="default: auditbeat-*,filebeat-* (linux) / winlogbeat-* (win)",
    )
    ap.add_argument(
        "--attack-start-time",
        default="",
        help="box-side kill-chain start 'HH:MM:SSZ' for a tight DWELL window (falls back to the manifest window)",
    )
    ap.add_argument(
        "--attack-end-time", default="", help="box-side kill-chain complete 'HH:MM:SSZ'"
    )
    ns = ap.parse_args(argv)

    data = yaml.safe_load(Path(ns.manifest).read_text(encoding="utf-8")) or {}
    tempo = load_tempo(ns.manifest)
    slug = data.get("slug", "")
    t0 = ing.resolve_anchor_epoch(ns.anchor, ns.runs_dir)
    indices = ns.indices or (
        "auditbeat-*,filebeat-*" if ns.host == "linux" else "winlogbeat-*"
    )

    # Run window from .runs/attack-<host>.json; phases from the sidecar or derived from the manifest.
    run = {}
    run_path = Path(ns.runs_dir) / f"attack-{ns.host}.json"
    if run_path.is_file():
        run = json.loads(run_path.read_text(encoding="utf-8"))
    start_iso, end_iso = run.get("start"), run.get("end")
    # #3 (review round 2): phase-slice over the ACTUAL box-side attack window when available;
    # safe-fallback to the manifest window on any missing/invalid box time (no behaviour change).
    _manifest_win = (start_iso, end_iso)
    start_iso, end_iso = resolve_attack_window(
        start_iso, end_iso, ns.attack_start_time, ns.attack_end_time, t0
    )
    sys.stderr.write(
        f"DWELL phasing window: {start_iso} .. {end_iso} "
        f"({'manifest fallback' if (start_iso, end_iso) == _manifest_win else 'box-side kill-chain window'})\n"
    )
    if ns.stages:
        stages = json.loads(Path(ns.stages).read_text(encoding="utf-8"))
    elif start_iso and end_iso:
        stages = step_windows(
            data.get("kill_chain"),
            ing._parse_iso_epoch(start_iso),
            ing._parse_iso_epoch(end_iso),
            ns.host,
        )
    else:
        stages = []

    if ns.apply:
        if not ns.es_pass:
            sys.stderr.write("ERROR: --es-pass (or ES_PASS) required for --apply\n")
            return 2
        sess = _es_session(ns.es_pass)
        try:
            events = query_window(sess, ns.es_url, indices, start_iso, end_iso)
        except DwellWindowTooLarge as exc:
            # Fail closed: a partially staged campaign reads as a real timeline but isn't one.
            sys.stderr.write(f"ERROR: {exc}\n")
            return 3
        plan_events = [
            {
                "id": e["id"],
                "index": e["index"],
                "@timestamp": e["source"].get("@timestamp"),
                "technique": "",
            }
            for e in events
        ]
        plan = plan_dwell(plan_events, stages, tempo, slug, t0)
        phase_hist: dict[str, int] = {}
        for p in plan:
            phase_hist[p["phase"]] = phase_hist.get(p["phase"], 0) + 1
        reindexed, deleted = apply_plan(
            sess, ns.es_url, events, plan, indices, ing._epoch_to_iso(t0)
        )
        dwell_days = int(tempo.get("dwell_days", 21))
        # Carry the profile's executed techniques for THIS host so `make coverage` (which reads
        # this manifest when it is the newest run) scores the DWELL-moved TTPs over the widened
        # window instead of reporting them as false misses.
        techniques: list[str] = []
        for s in data.get("kill_chain") or []:
            tech = s.get("technique")
            if (
                s.get("tool", "art") == "art"
                and not s.get("gated")
                and s.get("host", ns.host) == ns.host
                and tech
                and tech not in techniques
            ):
                techniques.append(tech)
        Path(ns.runs_dir).mkdir(exist_ok=True)
        (Path(ns.runs_dir) / f"dwell-{slug}.json").write_text(
            json.dumps(
                {
                    "slug": slug,
                    "host": ns.host,
                    "index": indices,
                    "since": ing._epoch_to_iso(t0 - (dwell_days + 2) * 86400),
                    "until": ing._epoch_to_iso(t0),
                    "window_days": dwell_days,
                    "techniques": techniques,
                    "reindexed": reindexed,
                    "deleted": deleted,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        spread = (
            " ".join(f"{ph}={n}" for ph, n in sorted(phase_hist.items())) or "(none)"
        )
        left_live = len(events) - len(plan)
        print(
            f"DWELL applied ({slug}/{ns.host}): {reindexed} events backdated into "
            f"*-baseline-*, {deleted} live originals deleted; burst left live at T0. "
            f"[phase spread: {spread}; left-live(burst)={left_live}]"
        )
        return 0

    # plan-only mode (no ES): events from --events or stdin
    events = json.loads(
        Path(ns.events).read_text(encoding="utf-8") if ns.events else sys.stdin.read()
    )
    plan = plan_dwell(events, stages, tempo, slug, t0)
    print(
        json.dumps(
            {"slug": slug, "t0": ing._epoch_to_iso(t0), "reindex": plan}, indent=2
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
