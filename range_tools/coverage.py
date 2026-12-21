"""Detection-coverage validation loop (Phase A, Initiative 1).

Closes the loop the range already implies: it generates *ground-truth-labelled*
attack telemetry (ART kill-chains with known MITRE technique IDs) but never
measured *which detections actually fired*. This module:

  1. compiles SigmaHQ rules -> Elasticsearch Lucene queries (pySigma),
  2. runs each query against the live range indices,
  3. scores coverage = distinct(techniques detected) / distinct(techniques run),
  4. emits an ATT&CK Navigator layer (ran vs detected vs missed).

Design notes
------------
* The PURE helpers (`normalize_attack_tag`, `coverage_score`, `navigator_layer`,
  `CoverageResult`) import nothing heavy, so the free PR pipeline can unit-test
  them without the `coverage` dependency group installed.
* pySigma is imported lazily inside `compile_ruleset`, so importing this module
  never requires the backend to be present.
* "real rules firing" on this range MUST come from Sigma-compiled-to-ES queries
  we run ourselves: Elastic's prebuilt detection *engine* is Kibana-only and the
  range runs bare ES (no Kibana/Fleet).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import warnings
from dataclasses import dataclass, field
from pathlib import Path

import requests

# The range ES uses a self-signed CA reached over an SSM tunnel; we pass verify=False
# deliberately, so silence the per-request urllib3 warning (parity with the ingesters).
warnings.filterwarnings("ignore", message="Unverified HTTPS request")

_TECH_RE = re.compile(r"^t(\d{4})(?:[._](\d{3}))?$")

# Navigator layer colours (ran-but-missed = red, detected = green, extra = blue).
_COLOR_DETECTED = "#2ca02c"
_COLOR_MISSED = "#d62728"
_COLOR_EXTRA = "#1f77b4"

# Known pySigma pipeline presets -> builder. Resolved lazily (pySigma optional).
_PIPELINE_PRESETS = ("ecs_windows", "ecs_windows_old", "ecs_zeek_beats")


class CoverageESError(Exception):
    """A systemic Elasticsearch failure (unreachable / auth / missing index /
    server error) that MUST fail the coverage run. Without this, every query would
    silently return 0 and the run would publish a 0%/partial score indistinguishable
    from genuine detection misses (review P2)."""


class CoverageESConnError(CoverageESError):
    """A *transient* connectivity failure (connection refused / read timeout) — worth
    a retry. SSM tunnels occasionally stall on the first request even though the ES
    query itself is sub-second, so preflight retries these before giving up."""


class _QueryRejected(Exception):
    """ES rejected one Sigma-derived query (HTTP 400) — per-rule and non-fatal;
    the rule is counted as errored, not as a detection miss."""


def normalize_attack_tag(tag: str) -> str | None:
    """Normalise a Sigma ATT&CK tag to a canonical technique ID, or None.

    'attack.t1059' -> 'T1059', 'attack.t1059.001'/'t1059_001' -> 'T1059.001'.
    Returns None for tactic/group/software/CVE tags (anything not TXXXX[.YYY]).
    """
    if not tag:
        return None
    name = tag.split("attack.", 1)[-1].strip().lower()
    m = _TECH_RE.match(name)
    if not m:
        return None
    base, sub = m.group(1), m.group(2)
    return f"T{base}.{sub}" if sub else f"T{base}"


def coverage_score(ran: set[str], detected: set[str]) -> dict:
    """Score detection coverage of the techniques that were actually run."""
    ran = set(ran)
    detected_in_run = ran & set(detected)
    run_n = len(ran)
    pct = round(100.0 * len(detected_in_run) / run_n, 1) if run_n else 0.0
    return {
        "techniques_run": run_n,
        "techniques_detected": len(detected_in_run),
        "coverage_pct": pct,
        "detected": sorted(detected_in_run),
        "missed": sorted(ran - detected_in_run),
    }


def navigator_layer(
    ran: set[str], detected: set[str], name: str = "crowdsentinel-range-coverage"
) -> dict:
    """Build an ATT&CK Navigator v4.5 layer: detected=green, missed=red, extra=blue."""
    ran, detected = set(ran), set(detected)
    techniques: list[dict] = []
    for tid in sorted(ran):
        is_det = tid in detected
        techniques.append(
            {
                "techniqueID": tid,
                "score": 100 if is_det else 50,
                "color": _COLOR_DETECTED if is_det else _COLOR_MISSED,
                "comment": "detected" if is_det else "ran, not detected",
                "enabled": True,
            }
        )
    for tid in sorted(detected - ran):
        techniques.append(
            {
                "techniqueID": tid,
                "score": 25,
                "color": _COLOR_EXTRA,
                "comment": "detection fired (not in run set)",
                "enabled": True,
            }
        )
    return {
        "name": name,
        "versions": {"layer": "4.5", "navigator": "4.9.1", "attack": "15"},
        "domain": "enterprise-attack",
        "description": "CrowdSentinel Range detection coverage (auto-generated).",
        "techniques": techniques,
        "legendItems": [
            {"label": "detected", "color": _COLOR_DETECTED},
            {"label": "ran, not detected", "color": _COLOR_MISSED},
            {"label": "detection fired (not in run set)", "color": _COLOR_EXTRA},
        ],
        "sorting": 3,
        "hideDisabled": False,
    }


@dataclass
class CompiledRule:
    """A single Sigma rule compiled to one-or-more ES Lucene queries."""

    rule_id: str
    title: str
    techniques: set[str]
    queries: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class CoverageResult:
    ran: set[str]
    detected: set[str]
    rules_total: int = 0
    rules_compiled: int = 0
    rules_matched: int = 0
    query_errors: int = 0
    rules_errored: int = (
        0  # rules in batches that failed (e.g. ES heap/429) and were skipped
    )

    def to_dict(self) -> dict:
        return {
            "score": coverage_score(self.ran, self.detected),
            "rules_total": self.rules_total,
            "rules_compiled": self.rules_compiled,
            "rules_matched": self.rules_matched,
            "query_errors": self.query_errors,
            "rules_errored": self.rules_errored,
        }


def _build_pipeline(name: str):
    """Resolve a pipeline preset name to a pySigma ProcessingPipeline (lazy import)."""
    from sigma.pipelines.elasticsearch import (
        ecs_windows,
        ecs_windows_old,
        ecs_zeek_beats,
    )

    if name == "ecs_windows":
        from sigma.pipelines.sysmon import sysmon_pipeline

        return sysmon_pipeline() + ecs_windows()
    if name == "ecs_windows_old":
        return ecs_windows_old()
    if name == "ecs_zeek_beats":
        return ecs_zeek_beats()
    raise ValueError(f"unknown pipeline preset '{name}' (known: {_PIPELINE_PRESETS})")


def compile_ruleset(
    rules_dir: str | Path, pipeline: str = "ecs_windows"
) -> list[CompiledRule]:
    """Compile every Sigma rule under `rules_dir` to ES Lucene queries.

    Each rule is compiled independently so one malformed rule cannot abort the
    batch — failures are captured on the CompiledRule.error field.
    """
    from sigma.backends.elasticsearch import LuceneBackend
    from sigma.collection import SigmaCollection

    pipe = _build_pipeline(pipeline)
    backend = LuceneBackend(processing_pipeline=pipe)
    rules_dir = Path(rules_dir)
    files = sorted(rules_dir.rglob("*.yml")) + sorted(rules_dir.rglob("*.yaml"))
    compiled: list[CompiledRule] = []
    for f in files:
        try:
            col = SigmaCollection.load_ruleset([str(f)])
        except Exception as exc:  # malformed YAML / unsupported construct
            compiled.append(CompiledRule(str(f), f.stem, set(), error=str(exc)[:200]))
            continue
        for rule in col.rules:
            techs = {
                t
                for t in (normalize_attack_tag(tag.name) for tag in rule.tags)
                if t is not None
            }
            cr = CompiledRule(str(rule.id or f.stem), str(rule.title), techs)
            try:
                cr.queries = list(backend.convert_rule(rule))
            except Exception as exc:
                cr.error = str(exc)[:200]
            compiled.append(cr)
    return compiled


def _es_search(
    es_url: str,
    indices: str,
    body: dict,
    auth: tuple[str, str] | None,
    verify: bool,
    timeout: int = 30,
    retries: int = 5,
    backoff: float = 2.0,
) -> dict:
    """POST a search and return the parsed body.

    Retries *transient* failures (connection refused / read timeout / 5xx) — SSM
    tunnels intermittently stall a single request even though the query itself is
    sub-second, and one stalled query must not abort a 1000+ rule sweep. Fails fast
    (no retry) on deterministic errors: auth (401/403), missing index (404). A
    per-query HTTP 400 raises _QueryRejected (the caller skips just that rule). When
    retries are exhausted on a transient error, raises CoverageESConnError so a
    genuine outage still fails the run loudly.
    """
    url = f"{es_url.rstrip('/')}/{indices}/_search"
    last: CoverageESConnError | None = None
    for attempt in range(1, retries + 1):
        try:
            resp = requests.post(
                url, json=body, auth=auth, verify=verify, timeout=timeout
            )
        except requests.RequestException as exc:
            last = CoverageESConnError(f"cannot reach Elasticsearch at {es_url}: {exc}")
            if attempt < retries:
                time.sleep(backoff * attempt)
                continue
            raise last from exc
        if resp.status_code in (401, 403):
            raise CoverageESError(
                f"Elasticsearch auth failed (HTTP {resp.status_code}) — check --es-user/--es-pass"
            )
        if resp.status_code == 404:
            raise CoverageESError(f"Elasticsearch indices not found: {indices}")
        if resp.status_code == 400:
            raise _QueryRejected(resp.text[:200])
        if resp.status_code == 429 or resp.status_code >= 500:
            # 429 = circuit-breaker / too-many-requests: the node is momentarily
            # heap-pressured (common on the small single-node range ES). Back off
            # and retry rather than aborting the whole sweep.
            last = CoverageESConnError(
                f"Elasticsearch overloaded (HTTP {resp.status_code})"
            )
            if attempt < retries:
                time.sleep(backoff * attempt)
                continue
            raise last
        if resp.status_code >= 400:
            raise CoverageESError(
                f"Elasticsearch error (HTTP {resp.status_code}): {resp.text[:200]}"
            )
        return resp.json()
    raise last  # pragma: no cover - loop always returns or raises above


def preflight(
    es_url: str,
    indices: str,
    auth: tuple[str, str] | None = None,
    verify: bool = True,
    timeout: int = 15,
    window: tuple[str, str] | None = None,
) -> int:
    """Verify ES is reachable/authorized and `indices` resolves; return doc count.

    Run once before the rule sweep so a down tunnel / wrong creds / missing index
    fails the run loudly (CoverageESError) instead of being scored as 0% coverage.
    Transient stalls are retried inside _es_search; deterministic errors fail at once.
    When `window` is given, counts docs IN that window so the caller can refuse to score
    a window that has no telemetry (the attack didn't run / didn't ship).
    """
    if window:
        query: dict = {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": window[0], "lte": window[1]}}}
                ]
            }
        }
    else:
        query = {"match_all": {}}
    data = _es_search(
        es_url,
        indices,
        {"size": 0, "track_total_hits": True, "query": query},
        auth,
        verify,
        timeout,
    )
    return int(data.get("hits", {}).get("total", {}).get("value", 0))


def query_hits(
    es_url: str,
    indices: str,
    query: str,
    window: tuple[str, str] | None = None,
    auth: tuple[str, str] | None = None,
    verify: bool = True,
    timeout: int = 30,
) -> int:
    """Return the document count matching a Lucene `query_string`.

    Raises CoverageESError on systemic ES failure (propagates → fails the run);
    raises _QueryRejected if ES rejects this specific query (per-rule, non-fatal).
    """
    # We only need "did ANY doc match?", not an exact count — `terminate_after: 1`
    # stops collection at the first hit, which is far cheaper on a heap-pressured node
    # (and avoids tripping the parent circuit breaker on a 1000+ rule sweep).
    body: dict = {
        "size": 0,
        "terminate_after": 1,
        "track_total_hits": True,
        "query": {
            "bool": {
                "must": [{"query_string": {"query": query, "analyze_wildcard": True}}]
            }
        },
    }
    if window:
        body["query"]["bool"]["filter"] = [
            {"range": {"@timestamp": {"gte": window[0], "lte": window[1]}}}
        ]
    data = _es_search(es_url, indices, body, auth, verify, timeout)
    return int(data.get("hits", {}).get("total", {}).get("value", 0))


def measure(
    ran: set[str],
    compiled: list[CompiledRule],
    es_url: str,
    indices: str,
    window: tuple[str, str] | None = None,
    auth: tuple[str, str] | None = None,
    verify: bool = True,
    batch_size: int = 0,
    batch_pause: float = 1.0,
    batch_retries: int = 1,
) -> CoverageResult:
    """Run each compiled rule against ES; a hit credits all its techniques.

    Fails fast with CoverageESError if ES is unreachable/unauthorized or the indices
    are missing (preflight), so a broken connection never masquerades as 0% coverage.
    Per-query HTTP 400s are counted as errors and skipped, not scored as misses.

    `batch_size > 0` runs the query phase in chunks (recommended for the full ruleset
    on a small/flaky node) — see the batching note below.
    """
    compiled_ok = [c for c in compiled if c.error is None and c.queries]
    if not compiled_ok:
        raise CoverageESError(
            "no rules compiled to run — empty/typoed rules dir, or every rule failed to "
            "compile for this pipeline (refusing to publish a misleading 0-rule report)"
        )
    in_window = preflight(es_url, indices, auth, verify, window=window)
    if window and in_window == 0:
        raise CoverageESError(
            f"no telemetry in window {window[0]}..{window[1]} for {indices} — "
            f"did the attack run and ship? (refusing to report 0% from an empty window)"
        )

    # Batching: run the ES query phase in chunks so the full ruleset completes on a
    # small/heap-pressured node or flaky tunnel instead of one long marathon. A batch
    # that stays systemically failed (e.g. a heavy rule that keeps tripping the parent
    # circuit breaker) is recorded as rules_errored and SKIPPED — the run continues and
    # the report is explicit about what didn't run (never a silent partial). A short
    # Python pause between batches lets the node GC. If EVERY batch fails, we raise
    # (that's a real systemic failure, not 0% coverage).
    if batch_size and batch_size > 0:
        batches = [
            compiled_ok[i : i + batch_size]
            for i in range(0, len(compiled_ok), batch_size)
        ]
    else:
        batches = [compiled_ok] if compiled_ok else []

    detected: set[str] = set()
    matched = 0
    query_errors = 0
    rules_errored = 0
    for bi, batch in enumerate(batches):
        for attempt in range(1, batch_retries + 2):  # 1 try + batch_retries retries
            try:
                d, m, qe = _run_rules(batch, es_url, indices, window, auth, verify)
                detected |= d
                matched += m
                query_errors += qe
                break
            except CoverageESError:
                if attempt <= batch_retries:
                    time.sleep(
                        batch_pause * attempt
                    )  # let the node recover, then retry
                    continue
                rules_errored += len(batch)  # batch stayed down -> skip, keep going
        if batch_pause and bi < len(batches) - 1:
            time.sleep(batch_pause)  # ease heap pressure between batches

    if compiled_ok and rules_errored == len(compiled_ok):
        raise CoverageESError(
            "every rule batch failed against Elasticsearch — systemic failure, not 0% "
            "coverage (check the tunnel / node health)"
        )
    return CoverageResult(
        ran=set(ran),
        detected=detected,
        rules_total=len(compiled),
        rules_compiled=len(compiled_ok),
        rules_matched=matched,
        query_errors=query_errors,
        rules_errored=rules_errored,
    )


def _run_rules(
    rules: list[CompiledRule],
    es_url: str,
    indices: str,
    window: tuple[str, str] | None,
    auth: tuple[str, str] | None,
    verify: bool,
) -> tuple[set[str], int, int]:
    """Run one batch of compiled rules. Returns (detected, matched, query_errors).

    Propagates CoverageESError (systemic) so the caller can retry/skip the whole batch;
    per-query HTTP 400s are counted as query_errors and skipped (not fatal).
    """
    detected: set[str] = set()
    matched = 0
    query_errors = 0
    for cr in rules:
        for q in cr.queries:
            try:
                if query_hits(es_url, indices, q, window, auth, verify) > 0:
                    detected |= cr.techniques
                    matched += 1
                    break
            except _QueryRejected:
                query_errors += 1
                continue
    return detected, matched, query_errors


def _load_scenarios(scenarios_dir: str | Path, host: str | None = None) -> list[dict]:
    """Parse scenario manifests, optionally restricted to those targeting `host`.

    Manifests with no host on any kill_chain step are always included (host-agnostic).
    """
    import yaml

    out: list[dict] = []
    for f in sorted(Path(scenarios_dir).rglob("*.yml")):
        if f.name == "schema.json":
            continue
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
            continue
        if host:
            hosts = {
                step.get("host")
                for step in (data.get("kill_chain", []) or [])
                if step.get("host")
            }
            if hosts and host not in hosts:
                continue
        out.append(data)
    return out


def ran_from_scenarios(scenarios_dir: str | Path, host: str | None = None) -> set[str]:
    """Collect ground-truth technique IDs from scenario manifests.

    When `host` is given, a manifest's techniques are restricted to those whose EXECUTABLE
    kill-chain step targets that host — so a cross-platform manifest (e.g. apt41 with a Linux
    leg + a Windows step) scores each technique only on the host it actually ran on, instead
    of leaking its Linux ground-truth into the Windows run-set. Host-agnostic manifests (no
    per-step host) keep their full ground-truth.
    """
    techs: set[str] = set()
    for data in _load_scenarios(scenarios_dir, host):
        gt = {
            n
            for t in (data.get("ground_truth", {}) or {}).get("techniques", []) or []
            if (n := normalize_attack_tag(t))
        }
        if host:
            host_techs = {
                n
                for step in (data.get("kill_chain", []) or [])
                if step.get("host") == host
                and step.get("tool", "art") != "none-gap"
                and not step.get("gated")
                and step.get("technique")
                and (n := normalize_attack_tag(step["technique"]))
            }
            techs |= (gt & host_techs) if host_techs else gt
        else:
            techs |= gt
    return techs


def evaluate_expected_detections(
    scenarios_dir: str | Path,
    es_url: str,
    default_indices: str,
    window: tuple[str, str] | None = None,
    auth: tuple[str, str] | None = None,
    verify: bool = True,
    host: str | None = None,
) -> list[dict]:
    """Evaluate each scenario's declared `expected_detections` SEPARATELY from generic
    technique coverage (adversarial review): a broad Sigma rule matching a technique does
    NOT prove the scenario's specific detection fired. Each expected_detection that has a
    runnable `query` is executed (windowed) against its `index`; ones without a query are
    reported as 'not-evaluated' — never silently counted as green.
    """
    results: list[dict] = []
    for data in _load_scenarios(scenarios_dir, host):
        name = data.get("name", "?")
        for ed in data.get("expected_detections", []) or []:
            rule = ed.get("rule", "?")
            idx = ed.get("index") or default_indices
            query = ed.get("query")
            if not query:
                status = "not-evaluated"
            else:
                try:
                    hits = query_hits(es_url, idx, query, window, auth, verify)
                    status = "fired" if hits > 0 else "missed"
                except _QueryRejected:
                    status = "query-error"
            results.append(
                {"scenario": name, "rule": rule, "index": idx, "status": status}
            )
    return results


def _print_report(result: CoverageResult) -> None:
    s = result.to_dict()["score"]
    print("\n=== CrowdSentinel Range — detection coverage ===")
    errnote = f", {result.query_errors} query errors" if result.query_errors else ""
    skipnote = (
        f", {result.rules_errored} SKIPPED (batch failed)"
        if result.rules_errored
        else ""
    )
    print(
        f"rules: {result.rules_compiled}/{result.rules_total} compiled, "
        f"{result.rules_matched} matched live data{errnote}{skipnote}"
    )
    print(
        f"techniques run: {s['techniques_run']} | detected: "
        f"{s['techniques_detected']} | coverage: {s['coverage_pct']}%"
    )
    if s["detected"]:
        print(f"  detected: {', '.join(s['detected'])}")
    if s["missed"]:
        print(f"  MISSED:   {', '.join(s['missed'])}")


def _print_expected(eds: list[dict]) -> None:
    if not eds:
        return
    evaluable = [e for e in eds if e["status"] in ("fired", "missed")]
    fired = sum(1 for e in eds if e["status"] == "fired")
    print(
        f"\n--- scenario expected detections: {fired}/{len(evaluable)} fired "
        f"({len(eds)} declared, {len(eds) - len(evaluable)} not runnable) ---"
    )
    mark = {
        "fired": "FIRED",
        "missed": "MISS ",
        "not-evaluated": "skip ",
        "query-error": "ERR  ",
    }
    for e in eds:
        print(f"  [{mark.get(e['status'], '?')}] {e['scenario']}: {e['rule']}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Detection-coverage loop (Sigma -> ES).")
    ap.add_argument("--rules-dir", required=True, help="Directory of Sigma .yml rules")
    ap.add_argument("--es-url", default="http://localhost:9200")
    ap.add_argument("--indices", default="winlogbeat-*")
    ap.add_argument("--pipeline", default="ecs_windows", choices=_PIPELINE_PRESETS)
    ap.add_argument("--techniques", help="Comma-separated technique IDs that were run")
    ap.add_argument("--scenarios-dir", help="Derive run techniques from manifests")
    ap.add_argument(
        "--host",
        choices=["windows", "linux"],
        help="Restrict scenario run-set to this host (matches the measured indices)",
    )
    ap.add_argument("--since", help="ISO8601 window start (@timestamp gte)")
    ap.add_argument("--until", help="ISO8601 window end (@timestamp lte)")
    ap.add_argument("--es-user")
    ap.add_argument("--es-pass")
    ap.add_argument("--insecure", action="store_true", help="Skip TLS verification")
    ap.add_argument(
        "--batch-size",
        type=int,
        default=0,
        help="Run the ES query phase in chunks of this many rules (0 = one pass). "
        "Recommended for the full ruleset on a small/flaky node.",
    )
    ap.add_argument(
        "--batch-pause",
        type=float,
        default=1.0,
        help="Seconds to pause between batches (lets the node GC).",
    )
    ap.add_argument("--navigator-out", help="Write an ATT&CK Navigator layer here")
    ap.add_argument("--json-out", help="Write the coverage result JSON here")
    ap.add_argument("--fail-under", type=float, help="Exit 1 if coverage%% below this")
    args = ap.parse_args(argv)

    if args.techniques:
        ran = {
            n
            for n in (normalize_attack_tag(t) for t in args.techniques.split(","))
            if n
        }
    elif args.scenarios_dir:
        ran = ran_from_scenarios(args.scenarios_dir, host=args.host)
    else:
        ap.error("provide --techniques or --scenarios-dir")

    compiled = compile_ruleset(args.rules_dir, args.pipeline)
    auth = (args.es_user, args.es_pass) if args.es_user else None
    window = (args.since, args.until) if args.since and args.until else None
    try:
        result = measure(
            ran,
            compiled,
            args.es_url,
            args.indices,
            window,
            auth,
            not args.insecure,
            batch_size=args.batch_size,
            batch_pause=args.batch_pause,
        )
    except CoverageESError as exc:
        # Do NOT write a report — a systemic ES failure is not "0% coverage".
        print(f"FATAL: coverage aborted — {exc}", file=sys.stderr)
        return 2
    _print_report(result)

    report = result.to_dict()
    # Evaluate scenario expected_detections SEPARATELY from generic technique coverage.
    if args.scenarios_dir:
        try:
            eds = evaluate_expected_detections(
                args.scenarios_dir,
                args.es_url,
                args.indices,
                window,
                auth,
                not args.insecure,
                host=args.host,
            )
        except CoverageESError as exc:
            print(f"FATAL: expected-detection eval aborted — {exc}", file=sys.stderr)
            return 2
        report["expected_detections"] = eds
        _print_expected(eds)

    if args.navigator_out:
        Path(args.navigator_out).write_text(
            json.dumps(navigator_layer(result.ran, result.detected), indent=2),
            encoding="utf-8",
        )
        print(f"navigator layer -> {args.navigator_out}")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"coverage json   -> {args.json_out}")

    if args.fail_under is not None:
        pct = result.to_dict()["score"]["coverage_pct"]
        if pct < args.fail_under:
            print(
                f"FAIL: coverage {pct}% < required {args.fail_under}%", file=sys.stderr
            )
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
