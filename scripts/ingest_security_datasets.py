#!/usr/bin/env python3
"""Ingest OTRF Security-Datasets (Mordor) into Elasticsearch (Phase A, Initiative 2).

Adds a curated, PINNED set of real-world ATT&CK-labelled Windows event datasets so a
fresh investigation has more variety than the live kill-chain + EVTX corpus alone.

Mirrors scripts/evtx_bulk_ingest.py: the same flat `winlog.channel` / `event.code` /
`winlog.event_data.*` shape, so these datasets are queryable exactly like the
evtx-attack-samples corpus. Datasets land in their own `securitydatasets-*` index and
are NEVER touched by attack-cleanup (same isolation policy as the sample corpora).

OTRF datasets come in two shapes: Windows = Mordor NDJSON (.json, supported here);
Linux = raw auditd text (.log, skipped — needs an auditd parser, future work).

Usage:
    python3 ingest_security_datasets.py --dry-run          # download + parse only
    python3 ingest_security_datasets.py --es-host https://localhost:19200 \
        --es-user elastic --es-password "$PW" --es-ca-verify false
    # Tier 1 — spread the corpus across the last 60 days ending at the attack time,
    # so a fresh investigation sees a lived-in timeline instead of one tight burst:
    python3 ingest_security_datasets.py --rebase-window 60 ...
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import io
import json
import ntpath
import os
import sys
import time
import warnings
import zipfile
from datetime import datetime, timedelta, timezone

import requests

warnings.filterwarnings("ignore", message="Unverified HTTPS request")

# Pinned commit of OTRF/Security-Datasets for reproducibility (like the ART SHA pin).
PINNED_SHA = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"  # pragma: allowlist secret
_RAW = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{PINNED_SHA}"

# Curated cross-tactic set of small Windows (Mordor NDJSON) datasets. Each entry maps
# to the ATT&CK technique it primarily exercises (tagged onto every doc).
DATASETS = [
    (
        "datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip",
        "T1003.001",
    ),
    ("datasets/atomic/windows/discovery/host/cmd_seatbelt_group_user.zip", "T1087.001"),
    (
        "datasets/atomic/windows/execution/host/psh_powershell_httplistener.zip",
        "T1059.001",
    ),
    (
        "datasets/atomic/windows/persistence/host/cmd_userinitmprlogonscript_batch.zip",
        "T1037.001",
    ),
    (
        "datasets/atomic/windows/defense_evasion/host/cmd_bitsadmin_download_psh_script.zip",
        "T1197",
    ),
    (
        "datasets/atomic/windows/privilege_escalation/host/cmd_service_mod_fax.zip",
        "T1543.003",
    ),
]

# Mordor system fields handled explicitly; everything else -> winlog.event_data.*
_SYSTEM_KEYS = {
    "Channel",
    "EventID",
    "Hostname",
    "SourceName",
    "ProviderName",
    "TimeCreated",
    "@timestamp",
    "Message",
    "Task",
    "Opcode",
    "Keywords",
    "Level",
    "Version",
    "RecordNumber",
    "RecordId",
    "ThreadID",
    "ProcessID2",
}


def _normalize_ts(value: str) -> str:
    """Normalise a Mordor timestamp to an ES `date`-parseable ISO8601 string.

    Some datasets use `@timestamp: null` with `TimeCreated: '2020-10-18 07:50:06.220'`
    (space-separated, no zone), which the strict `date` mapping rejects. Convert to
    'YYYY-MM-DDTHH:MM:SS.sssZ'; values already ISO pass through (parity with
    scripts/evtx_bulk_ingest).
    """
    v = (value or "").strip()
    if not v:
        return ""
    if "T" not in v and " " in v:
        v = v.replace(" ", "T", 1)
    if "T" in v and not v.endswith("Z") and "+" not in v:
        v += "Z"  # naive (no zone) -> assume UTC
    return v


def _parse_iso_epoch(value: str) -> float | None:
    """Parse a normalised ISO8601 timestamp to epoch seconds (UTC). None if unparseable."""
    v = (value or "").strip()
    if not v:
        return None
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _epoch_to_iso(epoch: float) -> str:
    """Epoch seconds -> 'YYYY-MM-DDTHH:MM:SS.sssZ' (parity with _normalize_ts output)."""
    dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _coerce_str(v) -> str:
    """Coerce any value to a keyword string (avoids ES dynamic-mapping type conflicts)."""
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return str(v).lower()
    if isinstance(v, (int, float)):
        return str(v)
    if v is None:
        return ""
    return json.dumps(v, ensure_ascii=False)


def flatten_mordor_event(
    event: dict, source_file: str, technique: str, slug: str
) -> dict:
    """Flatten a Mordor NDJSON Windows event into the range's evtx-style flat doc."""
    channel = event.get("Channel") or ""
    eid_raw = event.get("EventID", 0)
    try:
        eid = int(eid_raw)
    except (TypeError, ValueError):
        eid = 0
    timestamp = _normalize_ts(event.get("@timestamp") or event.get("TimeCreated") or "")
    hostname = event.get("Hostname") or ""

    doc: dict = {
        "event.code": str(eid),
        "winlog.event_id": eid,
        "winlog.channel": channel,
        "winlog.provider_name": event.get("SourceName")
        or event.get("ProviderName")
        or "",
        "winlog.computer_name": hostname,
        "tags": ["security-datasets", "otrf", technique],
        "log.file.path": source_file,
        "event.dataset": "securitydatasets",
        "labels.otrf_dataset": slug,
        "labels.mitre_technique": technique,
        "host.os.type": "windows",
    }
    if timestamp:
        doc["@timestamp"] = timestamp
    if hostname:
        doc["host.name"] = hostname

    for k, v in event.items():
        if k in _SYSTEM_KEYS:
            continue
        safe_key = str(k).replace("@", "").replace(" ", "_").replace(".", "_")
        doc[f"winlog.event_data.{safe_key}"] = _coerce_str(v)

    # Derive event.module from channel (parity with evtx_bulk_ingest).
    ch = channel.lower()
    if "sysmon" in ch:
        doc["event.module"] = "sysmon"
    elif channel == "Security":
        doc["event.module"] = "security"
    elif "powershell" in ch:
        doc["event.module"] = "powershell"

    # Promote Sysmon process-creation fields to ECS (parity with evtx_bulk_ingest) so
    # ECS-field Sigma / CrowdSentinel rules match Mordor process telemetry too, not just
    # the raw winlog.event_data.* copies (review P2).
    image = doc.get("winlog.event_data.Image", "")
    if image:
        doc["process.executable"] = image
        doc["process.name"] = ntpath.basename(image)
    cmd = doc.get("winlog.event_data.CommandLine", "")
    if cmd:
        doc["process.command_line"] = cmd

    if eid == 4104:
        sbt = doc.get("winlog.event_data.ScriptBlockText", "")
        if sbt:
            doc["powershell.file.script_block_text"] = sbt
    return doc


def download(
    url: str, retries: int = 3, backoff: float = 2.0, timeout: int = 60
) -> bytes:
    """GET a dataset zip with retries — raw.githubusercontent.com intermittently
    returns 400/429/5xx, which should not fail the whole ingest. Raises on the last
    attempt so a genuinely-bad pinned URL still surfaces (review: don't fake success).
    """
    last: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            resp = requests.get(url, timeout=timeout)
            resp.raise_for_status()
            return resp.content
        except requests.RequestException as exc:
            last = exc
            if attempt < retries:
                time.sleep(backoff * attempt)
    raise last  # type: ignore[misc]


def parse_dataset_zip(raw: bytes, technique: str, slug: str) -> list[dict]:
    """Parse the .json (Mordor NDJSON) members of a dataset zip into flat docs."""
    docs: list[dict] = []
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        for name in zf.namelist():
            if not name.lower().endswith(".json"):
                continue  # .log auditd datasets unsupported (future work)
            for seq, line in enumerate(
                zf.read(name).decode("utf-8", "replace").splitlines()
            ):
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                doc = flatten_mordor_event(event, name, technique, slug)
                # Deterministic _id (slug|file|line) so re-running is IDEMPOTENT — the
                # same corpus overwrites in place instead of appending duplicates (P2).
                doc["_id"] = hashlib.sha256(f"{slug}|{name}|{seq}".encode()).hexdigest()
                docs.append(doc)
    return docs


# ---------------------------------------------------------------------------
# Tier 1 — timeline spread. Real corpora carry 2020 timestamps, so a fresh
# ingest lands the whole set years in the past OR (once rebased) in one tight
# burst. Rebasing scatters each capture to a deterministic, business-hours day
# within [T0 - window, T0], giving the SIEM digest a lived-in history instead
# of a single "ends moments ago" burst. See docs/plans/2026-07-05-baseline-
# timeline-spread.md.
# ---------------------------------------------------------------------------
def dataset_anchor_epoch(
    slug: str, t0_epoch: float, window_days: int, min_days_back: int = 2
) -> float:
    """Deterministic placement time for a whole dataset, within
    [t0 - window_days, t0 - min_days_back] days, weekday- and business-hours-biased.

    Pure function of (slug, t0_epoch, window_days): the same corpus rebased against the
    same anchor is byte-identical, so re-ingest stays idempotent (matches the sha256 _id
    contract). Different slugs hash to different days, so techniques spread across the
    window instead of piling into one burst.
    """
    h = int(hashlib.sha256(slug.encode()).hexdigest(), 16)
    span = max(1, window_days - min_days_back)
    day_offset = min_days_back + (h % span)
    t0 = datetime.fromtimestamp(t0_epoch, tz=timezone.utc)
    day = (t0 - timedelta(days=day_offset)).date()
    # Nudge weekends onto the preceding Friday so activity clusters on workdays.
    weekday = day.weekday()  # Mon=0 .. Sun=6
    if weekday == 5:  # Saturday
        day = day - timedelta(days=1)
    elif weekday == 6:  # Sunday
        day = day - timedelta(days=2)
    hour = 8 + (h >> 8) % 10  # 08:00–17:59 business hours
    minute = (h >> 16) % 60
    second = (h >> 24) % 60
    anchor = datetime(
        day.year, day.month, day.day, hour, minute, second, tzinfo=timezone.utc
    )
    return anchor.timestamp()


def rebase_docs(
    docs: list[dict], slug: str, t0_epoch: float, window_days: int
) -> list[dict]:
    """Return docs with @timestamp shifted so the dataset lands at a deterministic point
    in [t0 - window_days, t0], preserving each event's offset from the capture's start
    (so intra-capture timing stays realistic). window_days <= 0 disables (no-op).

    Returns NEW dicts (never mutates the input) and rewrites @timestamp only —
    event.ingested is left to ES so historical events look correctly backfilled.
    """
    if window_days <= 0 or not docs:
        return docs
    anchor = dataset_anchor_epoch(slug, t0_epoch, window_days)
    epochs = [_parse_iso_epoch(d.get("@timestamp", "")) for d in docs]
    known = [e for e in epochs if e is not None]
    base = min(known) if known else None
    out: list[dict] = []
    for doc, epoch in zip(docs, epochs):
        if base is None or epoch is None:
            new_epoch = anchor  # undated events pinned to the capture anchor
        else:
            new_epoch = anchor + (epoch - base)
        new_epoch = min(new_epoch, t0_epoch)  # never place events in the future
        out.append({**doc, "@timestamp": _epoch_to_iso(new_epoch)})
    return out


class AnchorError(ValueError):
    """No stable rebase anchor could be resolved — fail closed instead of drifting."""


def resolve_anchor_epoch(anchor_arg: str, runs_dir: str) -> float:
    """Resolve the rebase anchor T0 (epoch seconds). FAIL CLOSED so --rebase-window never
    silently drifts to wall-clock (which, with stable _ids, would rewrite the SAME events
    to new timestamps on every rerun — a moving history with no visible failure, review
    finding #2):

      * explicit --rebase-anchor: parsed if valid; the literal 'now' is the ONLY way to
        opt into a non-reproducible wall-clock anchor; anything else unparseable is an
        error (a typo must not degrade to now()).
      * else: the latest .runs/attack-*.json `end` — stable across reruns, and caps the
        spread exactly when the live attack ended.
      * else: raise — no stable anchor; the caller must pass --rebase-anchor.
    """
    if anchor_arg:
        if anchor_arg.strip().lower() == "now":
            return (
                time.time()
            )  # explicit, deliberate opt-in to a non-reproducible anchor
        e = _parse_iso_epoch(_normalize_ts(anchor_arg))
        if e is None:
            raise AnchorError(
                f"invalid --rebase-anchor {anchor_arg!r} (want ISO8601 or the literal 'now')"
            )
        return e
    latest: float | None = None
    for path in glob.glob(os.path.join(runs_dir, "attack-*.json")):
        try:
            with open(path, encoding="utf-8") as fh:
                manifest = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue
        end = _parse_iso_epoch(_normalize_ts(manifest.get("end", "")))
        if end is not None and (latest is None or end > latest):
            latest = end
    if latest is None:
        raise AnchorError(
            f"no attack manifest in {runs_dir} and no --rebase-anchor given; refusing to "
            "rebase against wall-clock (pass --rebase-anchor <ISO8601|now>)"
        )
    return latest


def write_baseline_manifest(
    runs_dir: str,
    index: str,
    window_days: int,
    t0_epoch: float,
    techniques: list[str],
) -> str:
    """Record the rebased corpus's search window (.runs/baseline-datasets.json) so
    coverage/hunts query the SAME window the data was spread INTO — otherwise a coverage
    run keyed off the attack manifest searches the burst and reports false misses for the
    rebased corpus (review finding #1: data and query windows must move together).

    `since` is padded past the weekend-nudge (min anchor can land window_days+2 back) so
    the recorded window is always a SUPERSET of every rebased event (over-covering an
    isolated corpus index is safe; under-covering is the bug).
    """
    since = _epoch_to_iso(t0_epoch - (window_days + 3) * 86400)
    until = _epoch_to_iso(t0_epoch)
    manifest = {
        "index": index,
        "window_days": window_days,
        "anchor_end": until,
        "since": since,
        "until": until,
        "techniques": sorted(techniques),
    }
    os.makedirs(runs_dir, exist_ok=True)
    path = os.path.join(runs_dir, "baseline-datasets.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    return path


def ensure_index(
    es_host: str, index: str, auth, verify: bool, timeout: int = 10
) -> None:
    """Create `index` with keyword mappings if absent (mirrors evtx_bulk_ingest).

    Without this, a fresh index lets ES infer mappings and identifier fields like
    `event.code` become `text`, so CrowdSentinel aggregations that use them without a
    `.keyword` suffix fail ("Fielddata is disabled") or behave differently from the
    evtx-attack-samples corpus (review P2). Keep these properties in sync with
    scripts/evtx_bulk_ingest.ensure_index.
    """
    url = f"{es_host.rstrip('/')}/{index}"
    try:
        head = requests.head(url, auth=auth, verify=verify, timeout=timeout)
    except requests.RequestException:
        return  # let the first bulk surface the real connection error
    if head.status_code != 404:
        return  # already exists — don't clobber an existing mapping
    mapping = {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "winlog.event_id": {"type": "integer"},
                "winlog.record_id": {"type": "keyword"},
                "event.code": {"type": "keyword"},
                "event.action": {"type": "keyword"},
                "source.ip": {"type": "keyword"},
                "destination.ip": {"type": "keyword"},
                "winlog.channel": {"type": "keyword"},
                "winlog.provider_name": {"type": "keyword"},
                "winlog.computer_name": {"type": "keyword"},
            }
        }
    }
    requests.put(url, json=mapping, auth=auth, verify=verify, timeout=timeout)


def bulk_index(
    es_host: str, index: str, docs: list[dict], auth, verify: bool
) -> tuple[int, int, str]:
    """Bulk-index docs. Returns (indexed, failed, first_error).

    ES returns HTTP 200 with `errors: true` when some/all documents are rejected
    (mapping/date conflicts, etc.). The caller must treat failed > 0 as a failure so
    `make ingest-datasets` never looks successful over an incomplete index (review P2).
    """
    indexed = 0
    failed = 0
    first_error = ""
    for start in range(0, len(docs), 500):
        batch = docs[start : start + 500]
        lines = []
        for d in batch:
            doc_id = d.pop("_id", None)  # deterministic id -> idempotent re-runs
            action = {"index": {"_index": index}}
            if doc_id:
                action["index"]["_id"] = doc_id
            lines.append(json.dumps(action))
            lines.append(json.dumps(d, ensure_ascii=False))
        body = "\n".join(lines) + "\n"
        resp = requests.post(
            f"{es_host.rstrip('/')}/_bulk",
            data=body.encode("utf-8"),
            headers={"Content-Type": "application/x-ndjson"},
            auth=auth,
            verify=verify,
            timeout=120,
        )
        resp.raise_for_status()
        payload = resp.json()
        if not payload.get("errors"):
            indexed += len(batch)
            continue
        for item in payload.get("items", []):
            idx = item.get("index", {})
            if idx.get("status", 500) < 300:
                indexed += 1
            else:
                failed += 1
                if not first_error:
                    err = idx.get("error", {}) or {}
                    first_error = f"{err.get('type', '?')}: {err.get('reason', '?')}"[
                        :160
                    ]
    return indexed, failed, first_error


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Ingest OTRF Security-Datasets into ES.")
    ap.add_argument("--es-host", default="https://localhost:19200")
    ap.add_argument("--es-user", default="elastic")
    ap.add_argument("--es-password", default="")
    ap.add_argument("--es-ca-verify", default="true")
    ap.add_argument("--index", default="securitydatasets-mordor")
    ap.add_argument("--dry-run", action="store_true", help="Download + parse only")
    ap.add_argument(
        "--rebase-window",
        type=int,
        default=0,
        metavar="DAYS",
        help="Spread events across the last DAYS ending at the attack time so the SIEM "
        "timeline looks lived-in (0 = keep original timestamps). See Tier 1.",
    )
    ap.add_argument(
        "--rebase-anchor",
        default="",
        metavar="ISO8601",
        help="Anchor T0 for --rebase-window; default: latest .runs/attack-*.json end. "
        "Pass the literal 'now' to deliberately use a (non-reproducible) wall-clock "
        "anchor; an invalid value or no anchor at all is a hard error (fail closed).",
    )
    ap.add_argument(
        "--runs-dir",
        default=None,
        help="Directory holding attack-*.json manifests (default: <repo>/.runs).",
    )
    args = ap.parse_args(argv)

    verify = args.es_ca_verify.lower() not in {"false", "0", "no"}
    auth = (args.es_user, args.es_password) if args.es_password else None

    # Tier 1: resolve the spread anchor ONCE so every dataset rebases against the same
    # T0 (deterministic + idempotent). Fail closed rather than drift to wall-clock
    # (review finding #2). Diagnostics go to stderr so they never pollute a caller that
    # parses stdout (the fetch_sigma_rules stdout-leak lesson).
    t0_epoch = 0.0
    runs_dir = args.runs_dir or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", ".runs"
    )
    if args.rebase_window > 0:
        try:
            t0_epoch = resolve_anchor_epoch(args.rebase_anchor, runs_dir)
        except AnchorError as exc:
            print(f"FATAL: {exc}", file=sys.stderr)
            return 2
        print(
            f"rebasing timestamps into the last {args.rebase_window}d ending "
            f"{_epoch_to_iso(t0_epoch)}",
            file=sys.stderr,
        )

    if not args.dry_run:
        # Create the index with keyword mappings BEFORE the first bulk so ES does
        # not infer `event.code` etc. as `text` (review P2).
        ensure_index(args.es_host, args.index, auth, verify)
    total = 0
    failed_items = 0
    failed_datasets: list[str] = []
    for path, technique in DATASETS:
        slug = path.rsplit("/", 1)[-1].removesuffix(".zip")
        url = f"{_RAW}/{path}"
        try:
            docs = parse_dataset_zip(download(url), technique, slug)
        except (requests.RequestException, zipfile.BadZipFile) as exc:
            print(f"  FAIL {slug}: {exc}", file=sys.stderr)
            failed_datasets.append(slug)
            continue
        if not docs:
            print(f"  FAIL {slug}: no events parsed", file=sys.stderr)
            failed_datasets.append(slug)
            continue
        if args.rebase_window > 0:
            docs = rebase_docs(docs, slug, t0_epoch, args.rebase_window)
        if args.dry_run:
            span = ""
            if args.rebase_window > 0 and docs:
                span = f"  @ {docs[0].get('@timestamp', '?')[:10]}"
            print(f"  [dry-run] {slug} ({technique}): {len(docs)} events parsed{span}")
            total += len(docs)
            continue
        n, nfail, err = bulk_index(args.es_host, args.index, docs, auth, verify)
        total += n
        failed_items += nfail
        status = "OK" if nfail == 0 else f"{nfail} FAILED ({err})"
        print(
            f"  {slug} ({technique}): indexed {n}/{len(docs)} -> {args.index}  [{status}]"
        )

    ok_datasets = len(DATASETS) - len(failed_datasets)
    verb = "parsed" if args.dry_run else "indexed"
    print(f"\n{verb} {total} events from {ok_datasets}/{len(DATASETS)} datasets")

    # Exit nonzero on ANY failure so the command never reports success over an
    # empty/incomplete index or after all downloads failed (review P2). The datasets
    # are pinned, so a download/parse failure signals drift and is worth surfacing.
    problems = []
    if failed_datasets:
        problems.append(
            f"{len(failed_datasets)} dataset(s) failed: {', '.join(failed_datasets)}"
        )
    if failed_items:
        problems.append(f"{failed_items} document(s) failed to index")
    if not args.dry_run and total == 0:
        problems.append("no events indexed")
    if problems:
        print("FATAL: " + "; ".join(problems), file=sys.stderr)
        return 1

    # Record the rebased corpus's search window so coverage/hunts query the SAME window
    # the data landed in (review finding #1). Only after a clean, real (non-dry-run)
    # rebased ingest — the manifest must reflect what is actually in ES.
    if args.rebase_window > 0 and not args.dry_run and total > 0:
        ok_techs = {
            tech
            for p, tech in DATASETS
            if p.rsplit("/", 1)[-1].removesuffix(".zip") not in failed_datasets
        }
        bpath = write_baseline_manifest(
            runs_dir, args.index, args.rebase_window, t0_epoch, sorted(ok_techs)
        )
        print(f"wrote baseline manifest {bpath}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
