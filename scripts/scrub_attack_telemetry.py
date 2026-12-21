#!/usr/bin/env python3
"""Scrub attack-harness telemetry from the range Elasticsearch.

After `make attack` / `make attack-windows`, the live beat indices contain two
kinds of telemetry:

  1. The *technique* layer  — systeminfo, schtasks, reg add, nslookup, findstr,
     `cat /etc/shadow`, Compress-Archive … : realistic adversary behaviour we
     WANT to keep for threat hunting.
  2. The *harness* layer    — Invoke-AtomicTest, install-atomicredteam,
     PurpleSharp, attack-tools.ps1, the run-killchain.sh wrapper, and the E2E
     sentinel `cs-range-<ts>` : the test-rig scaffolding that screams
     "synthetic" and would make a fresh investigation session dismiss the whole
     dataset as fake.

This tool deletes ONLY the harness layer (a tightly-curated marker set), leaving
the technique telemetry intact. It defaults to a DRY RUN (count + sample only);
pass --apply to actually _delete_by_query.

Connection style mirrors evtx_bulk_ingest.py (raw requests + (user, password)).
Index scope is winlogbeat-*/auditbeat-*/filebeat-* by default, so the intentional
sample indices (evtx-attack-samples, cef-ssh) are never touched.
"""

import argparse
import sys
import warnings

import requests

warnings.filterwarnings("ignore", message="Unverified HTTPS request")

# --- Harness markers -------------------------------------------------------
# Substrings that appear ONLY in test-rig command lines / images / file paths —
# never in a genuine ATT&CK technique's own behaviour. Matched as *marker* on
# wildcard- and keyword-typed fields (case-insensitive).
# Markers safe to match on an event's OWN command line / args — a genuine technique
# never names these in its own invocation (they ARE the rig). NOTE: never match the
# PARENT command line: every technique process is a child of the ART/kill-chain runner,
# so its parent names Invoke-AtomicTest — matching the parent would delete the very
# technique telemetry we must keep. Residual: surviving technique events still name a
# rig parent; only a deliberate parent-pivot reveals it.
CMDLINE_MARKERS = [
    "Invoke-AtomicTest",
    "Invoke-AtomicRedTeam",
    "Install-AtomicRedTeam",
    "install-atomicredteam",
    "Invoke-RangeScenario",
    "attack-tools.ps1",
    "PurpleSharp",
    "powershell-yaml",
    "run-killchain.sh",
    "killchain.generated.sh",
    "/opt/range/linux/attack",
    "/tmp/range-kc",
    # the CS IR demo plant stage's own fetch/run (scenarios/ir-demo): never in a planted command
    "ir-demo-plant",
    "scenarios/ir-demo",
]
CMDLINE_FIELDS = ["process.command_line", "process.args", "process.title"]

# Path markers appear in BOTH rig files and genuine technique command lines (an atomic
# reading a prereq from C:\AtomicRedTeam\atomics\…). Match them ONLY on the image /
# created-file path, never on a command line — so e.g. a real Compress-Archive whose
# arg references the atomics folder is preserved, while the ART module files / the
# PurpleSharp binary / file drops under those dirs are still removed.
# "SysCacheSvc" is the benign name attack-tools.ps1 gives the PurpleSharp binary
# (SysCacheSvc.exe). Without it the renamed binary's process/file events survive the scrub —
# a live rig tell — AND those same events carry its `/t T####` bare-ATT&CK-id command line, so
# scrubbing the binary path removes both tells at once. No genuine technique names SysCacheSvc.
# "killchain" catches the generated kill-chain files (killchain.<slug>.generated.sh /
# windows-killchain.<slug>.generated.ps1): when the box fetches/writes them, Sysmon EID 11
# FileCreate records the path — a "killchain.generated" tell that survives unless scrubbed on
# file.path. Path-only (no genuine technique creates a file named "killchain"). Live-test finding.
PATH_MARKERS = [
    "AtomicRedTeam",
    "AttackTools",
    "PurpleSharp",
    "SysCacheSvc",
    "killchain",
    "ir-demo-plant",
]
PATH_FIELDS = ["process.executable", "file.path"]

# Markers that live in analysed text fields (PowerShell 4104 script-block, and
# the raw Sysmon-for-Linux XML shipped in filebeat `message`). 'cs-range' is the
# planted E2E sentinel prefix — the single biggest "this is staged" tell.
PHRASE_FIELDS = ["powershell.file.script_block_text", "message"]
PHRASE_MARKERS = [
    "Invoke-AtomicTest",
    "Install-AtomicRedTeam",
    "install-atomicredteam",
    "Invoke-RangeScenario",
    "powershell-yaml",
    "cs-range",
    "run-killchain.sh",
    "killchain.generated.sh",
    "ir-demo-plant",
    "scenarios/ir-demo",
    # NOTE: the bare path tokens "AtomicRedTeam" / "atomic-red-team" / "redcanaryco"
    # were once here to clear PS-module-load text tells, but they OVER-MATCH genuine
    # techniques whose own command line names the ART folder — e.g. T1005
    # Compress-Archive writes its zip to C:\AtomicRedTeam\...\ExternalPayloads\, so the
    # technique's Sysmon EID1 `message` contains "AtomicRedTeam" and the scrub deleted
    # all 14 of them (and 18 other genuine TECHNIQUE_KEEP docs). This is exactly the
    # over-match PATH_MARKERS deliberately avoids (match only on executable/file.path,
    # never a command line). They stay in PATH_MARKERS (rig FILES) + INVESTIGATOR_TELLS
    # (residual probe REPORTS surviving text tells for a SOURCE-level fix — never widen
    # the delete to catch them, per the module's stated philosophy).
]

# Representative GENUINE technique behaviours — NEVER in the delete query. Counted
# before/after purely to prove the scrub did not touch real attack telemetry.
TECHNIQUE_KEEP = [
    "systeminfo",
    "ipconfig",
    "netstat",
    "whoami",
    "tasklist",
    "schtasks",
    "findstr",
    "Compress-Archive",
    "bitsadmin",  # Windows techniques
    "/etc/shadow",
    "/etc/passwd",
    "tar ",
    "ssh",  # Linux techniques
]

DEFAULT_INDICES = "winlogbeat-*,auditbeat-*,filebeat-*"


def build_query() -> dict:
    """bool/should over every (field, marker) pair; minimum_should_match=1."""
    should = []
    for field in CMDLINE_FIELDS:
        for marker in CMDLINE_MARKERS:
            should.append(
                {
                    "wildcard": {
                        field: {"value": f"*{marker}*", "case_insensitive": True}
                    }
                }
            )
    for field in PATH_FIELDS:
        for marker in PATH_MARKERS:
            should.append(
                {
                    "wildcard": {
                        field: {"value": f"*{marker}*", "case_insensitive": True}
                    }
                }
            )
    for field in PHRASE_FIELDS:
        for marker in PHRASE_MARKERS:
            should.append({"match_phrase": {field: marker}})
    return {"bool": {"should": should, "minimum_should_match": 1}}


# --- Independent residual probe -------------------------------------------
# The strings a fresh investigator would immediately recognise as "lab rig".
# Deliberately SEPARATE from the deletion markers above: reporting "rig remaining"
# by re-running the deletion query is circular (it is ~0 by construction after a
# delete). This probe answers the real question — "would an analyst still spot the
# rig?" — across every text field, and what it finds must be fixed at the SOURCE
# (the generator / installer), not by widening the delete.
INVESTIGATOR_TELLS = [
    "redcanaryco",
    "atomic-red-team",
    "AtomicRedTeam",
    "Invoke-Atomic",
    "Install-AtomicRedTeam",
    "PurpleSharp",
    "SysCacheSvc",
    "cs-range",
    "Invoke-RangeScenario",
    "killchain.generated",
    "run-killchain",
    "range-kc",
]
TELL_FIELDS_WILDCARD = CMDLINE_FIELDS + PATH_FIELDS
TELL_FIELDS_PHRASE = PHRASE_FIELDS


def _tell_clauses(marker: str) -> list:
    """should-clauses matching `marker` across wildcard- and text-typed fields."""
    clauses = [
        {"wildcard": {f: {"value": f"*{marker}*", "case_insensitive": True}}}
        for f in TELL_FIELDS_WILDCARD
    ]
    clauses += [{"match_phrase": {f: marker}} for f in TELL_FIELDS_PHRASE]
    return clauses


def residual_tells(sess: requests.Session, host: str, indices: str) -> dict:
    """Count surviving investigator-visible tells per marker (independent of the
    deletion query). Includes a regexp probe for bare ATT&CK technique-ID labels
    (T#### / T####.###) — real malware does not label itself with ATT&CK IDs, so
    their presence in telemetry is a rig tell. Returns only non-zero counts."""
    out: dict[str, int] = {}
    for tell in INVESTIGATOR_TELLS:
        q = {"bool": {"should": _tell_clauses(tell), "minimum_should_match": 1}}
        try:
            n = count(sess, host, indices, q)
        except requests.RequestException:
            n = -1
        if n:
            out[tell] = n
    # ATT&CK technique-ID labels (regexp on keyword-typed fields).
    tid_should = [
        {"regexp": {f: "T[0-9]{4}(\\.[0-9]{3})?"}} for f in CMDLINE_FIELDS + PATH_FIELDS
    ]
    try:
        n = count(
            sess,
            host,
            indices,
            {"bool": {"should": tid_should, "minimum_should_match": 1}},
        )
    except requests.RequestException:
        n = -1
    if n:
        out["T#### technique-id labels"] = n
    return out


def _session(user: str, password: str, verify) -> requests.Session:
    s = requests.Session()
    if user:
        s.auth = (user, password)
    s.verify = verify
    return s


def count(sess: requests.Session, host: str, indices: str, query: dict) -> int:
    r = sess.post(f"{host}/{indices}/_count", json={"query": query}, timeout=60)
    r.raise_for_status()
    return r.json().get("count", -1)


def wildcard_count(sess: requests.Session, host: str, indices: str, term: str) -> int:
    """Count genuine PROCESS-EXECUTION events whose command line contains `term`.

    Restricted to event.type:start (Sysmon EID 1 / Security 4688 / auditd execve) so the
    preservation guard measures real technique executions, NOT PowerShell module/pipeline
    logging (800/4103) that merely *mentions* the binary name — otherwise scrubbing a rig
    PS-log that references a technique (e.g. ART logging a `findstr` call) would spuriously
    trip the guard even though no real technique telemetry was lost.
    """
    q = {
        "bool": {
            "must": [
                {
                    "wildcard": {
                        "process.command_line": {
                            "value": f"*{term}*",
                            "case_insensitive": True,
                        }
                    }
                },
                {"term": {"event.type": "start"}},
            ]
        }
    }
    try:
        r = sess.post(f"{host}/{indices}/_count", json={"query": q}, timeout=60)
        r.raise_for_status()
        return r.json().get("count", -1)
    except requests.RequestException:
        return -1


def sample(sess: requests.Session, host: str, indices: str, query: dict, n: int):
    """Return up to n matched docs (index + the rig string) for human review."""
    body = {
        "size": n,
        "query": query,
        "_source": [
            "process.command_line",
            "process.executable",
            "file.path",
            "process.args",
            "powershell.file.script_block_text",
        ],
    }
    r = sess.post(f"{host}/{indices}/_search", json=body, timeout=60)
    r.raise_for_status()
    out = []
    for h in r.json().get("hits", {}).get("hits", []):
        src = h.get("_source", {})
        proc = src.get("process", {}) if isinstance(src.get("process"), dict) else {}
        ps = (
            src.get("powershell", {}) if isinstance(src.get("powershell"), dict) else {}
        )
        marker = (
            proc.get("command_line")
            or proc.get("executable")
            or src.get("file", {}).get("path")
            or (ps.get("file", {}) or {}).get("script_block_text")
            or proc.get("args")
            or "?"
        )
        out.append((h.get("_index", "?"), str(marker)[:160].replace("\n", " ")))
    return out


def delete(sess: requests.Session, host: str, indices: str, query: dict) -> int:
    r = sess.post(
        f"{host}/{indices}/_delete_by_query?conflicts=proceed&refresh=true",
        json={"query": query},
        timeout=300,
    )
    r.raise_for_status()
    return r.json().get("deleted", -1)


def main() -> int:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--es-host", default="https://localhost:19200")
    p.add_argument("--es-user", default="elastic")
    p.add_argument("--es-password", default="")
    p.add_argument(
        "--es-ca-verify", default="false", help='"true" | "false" | /path/to/ca'
    )
    p.add_argument("--indices", default=DEFAULT_INDICES)
    p.add_argument("--sample", type=int, default=8, help="rig docs to print for review")
    p.add_argument(
        "--apply",
        action="store_true",
        help="actually delete (default: dry-run count + sample only)",
    )
    args = p.parse_args()

    raw = args.es_ca_verify.lower()
    verify = True if raw == "true" else False if raw == "false" else args.es_ca_verify
    sess = _session(args.es_user, args.es_password, verify)
    query = build_query()

    print(f"== scrub target: {args.indices} on {args.es_host} ==")
    try:
        rig_before = count(sess, args.es_host, args.indices, query)
    except requests.RequestException as e:
        print(f"ERROR: cannot reach ES ({e}); is the tunnel up?", file=sys.stderr)
        return 1
    print(f"harness (rig) docs matched: {rig_before}")

    print(
        f"-- sample (up to {args.sample}); confirm these are ALL test-rig, not technique --"
    )
    for idx, marker in sample(sess, args.es_host, args.indices, query, args.sample):
        print(f"  [{idx}] {marker}")

    print("-- preservation probe (genuine techniques — must be unchanged by scrub) --")
    keep_before = {
        t: wildcard_count(sess, args.es_host, args.indices, t) for t in TECHNIQUE_KEEP
    }
    print("  " + "  ".join(f"{t}={n}" for t, n in keep_before.items() if n))

    def _report_residual(label: str) -> dict:
        tells = residual_tells(sess, args.es_host, args.indices)
        print(
            f"-- investigator-visible tells {label} (independent probe, NOT the delete query) --"
        )
        if tells:
            for tell, n in sorted(tells.items(), key=lambda kv: -kv[1]):
                print(f"  {tell}: {n}")
            print(
                "  ^ these survive the marker scrub — fix at the SOURCE (generator/installer)."
            )
        else:
            print("  none — no investigator-visible tells remain.")
        return tells

    if not args.apply:
        _report_residual("present now")
        print("\nDRY RUN — nothing deleted. Re-run with --apply to scrub.")
        return 0

    deleted = delete(sess, args.es_host, args.indices, query)
    rig_after = count(sess, args.es_host, args.indices, query)
    keep_after = {
        t: wildcard_count(sess, args.es_host, args.indices, t) for t in TECHNIQUE_KEEP
    }
    print(
        f"\nAPPLIED — deleted {deleted} harness docs (deletion-marker query; residual by that "
        f"same query: {rig_after} — circular, see independent probe below)."
    )
    residual = _report_residual("STILL PRESENT after scrub")
    drifted = {
        t: (keep_before[t], keep_after[t])
        for t in TECHNIQUE_KEEP
        if keep_before[t] != keep_after[t]
    }
    if drifted:
        print(f"WARNING: technique counts changed (review): {drifted}")
        return 2
    print("preservation OK — all genuine technique counts unchanged.")
    # Non-zero exit when investigator-visible tells survive: an honest scrub does
    # not claim success while an analyst could still spot the rig.
    if residual:
        print(
            "NOTE: investigator-visible tells remain (see above) — scrub is NOT fully clean."
        )
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
