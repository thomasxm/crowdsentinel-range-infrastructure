#!/usr/bin/env python3
"""
Bulk ingest EVTX attack samples into Elasticsearch using pyevtx-rs.
Bypasses Windows Event Log API entirely — reads raw EVTX binary.
Usage: python3 evtx_bulk_ingest.py [--evtx-dir DIR] [--es-host HOST] [--index INDEX]

Nothing here is tied to one machine or user. The EVTX directory is --evtx-dir or EVTX_DIR
(a copy of https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES). The Elasticsearch URL is
--es-host, else the first entry of ELASTICSEARCH_HOSTS, else the range tunnel on
localhost:RANGE_LPORT. Credentials and TLS checking default to ELASTICSEARCH_USERNAME,
ELASTICSEARCH_PASSWORD and VERIFY_CERTS, as in provisioning/seed/ingest_cef.py.
"""

import hashlib
import json
import ntpath
import os
import sys
import argparse
import warnings
import requests
from pathlib import Path
from evtx import PyEvtxParser

warnings.filterwarnings("ignore", message="Unverified HTTPS request")

# scripts/range.sh: the local end of the tunnel to the range's ES
DEFAULT_RANGE_LPORT = "19200"
EVTX_SAMPLES_URL = "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES"


def default_es_host(environ) -> str:
    """The first ELASTICSEARCH_HOSTS entry, else the range tunnel on localhost:RANGE_LPORT."""
    hosts = [
        h.strip()
        for h in environ.get("ELASTICSEARCH_HOSTS", "").split(",")
        if h.strip()
    ]
    if hosts:
        return hosts[0]
    return f"https://localhost:{environ.get('RANGE_LPORT') or DEFAULT_RANGE_LPORT}"


def _coerce_str(v) -> str:
    """Coerce any EventData value to a keyword string.

    The same key (e.g. ProcessId) appears as an integer in Sysmon EID 1 and
    as a hex string in Security 4688 events.  ES dynamic mapping sets the type
    from the first document it sees, then rejects later documents with an
    incompatible type — silently dropping attack events.  Storing every
    winlog.event_data.* value as a keyword string prevents all such conflicts.
    """
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return str(v).lower()
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, dict):
        text = v.get("#text") or v.get("text") or v.get("value")
        return str(text) if text is not None else json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return json.dumps(v, ensure_ascii=False)
    return "" if v is None else str(v)


def flatten_event(event_data: dict, source_file: str) -> dict:
    """Flatten nested EVTX JSON structure into ES-friendly flat doc."""
    sys_block = event_data.get("Event", {}).get("System", {})
    event_data_block = event_data.get("Event", {}).get("EventData", {}) or {}
    user_data_block = event_data.get("Event", {}).get("UserData", {}) or {}

    # Normalise EventID — can be {"#text": "1", "Qualifiers": ""} or plain int/str
    eid_raw = sys_block.get("EventID", 0)
    if isinstance(eid_raw, dict):
        eid = int(eid_raw.get("#text", 0))
    else:
        eid = int(eid_raw) if eid_raw else 0

    channel = sys_block.get("Channel") or ""
    provider = sys_block.get("Provider", {})
    if isinstance(provider, dict):
        provider_name = provider.get("@Name") or provider.get("#attributes", {}).get(
            "Name", ""
        )
    else:
        provider_name = str(provider) if provider else ""

    ts = sys_block.get("TimeCreated", {})
    if isinstance(ts, dict):
        timestamp = (
            ts.get("@SystemTime")
            or ts.get("SystemTime")
            or ts.get("#attributes", {}).get("SystemTime", "")
        )
    else:
        timestamp = str(ts) if ts else ""

    computer = sys_block.get("Computer", "")
    record_id = sys_block.get("EventRecordID", "")

    # Fall back to event_data UtcTime if SystemTime is missing
    if not timestamp:
        utc_time = (
            event_data_block.get("UtcTime", "")
            if isinstance(event_data_block, dict)
            else ""
        )
        if utc_time:
            # Convert "2019-07-19 14:42:51.257" → "2019-07-19T14:42:51.257Z"
            timestamp = utc_time.replace(" ", "T") + "Z"

    doc = {
        "event.code": str(eid),
        "winlog.event_id": eid,
        "winlog.channel": channel,
        "winlog.provider_name": provider_name,
        "winlog.computer_name": computer,
        "winlog.record_id": record_id,
        "tags": ["evtx-replay", "attack-sample"],
        "log.file.path": source_file,
        "event.dataset": "evtx_replay",
    }
    if timestamp:
        doc["@timestamp"] = timestamp

    # Flatten EventData / UserData into winlog.event_data.*
    combined_data = {}
    if isinstance(event_data_block, dict):
        combined_data.update(event_data_block)
    if isinstance(user_data_block, dict):
        combined_data.update(user_data_block)

    for k, v in combined_data.items():
        if k.startswith("@") or k == "#text":
            continue
        safe_key = k.replace("@", "").replace(" ", "_")
        doc[f"winlog.event_data.{safe_key}"] = _coerce_str(v)

    # Derive event.module from channel
    ch_lower = channel.lower()
    if "sysmon" in ch_lower:
        doc["event.module"] = "sysmon"
    elif channel == "Security":
        doc["event.module"] = "security"
    elif channel == "System":
        doc["event.module"] = "system"
    elif channel == "Application":
        doc["event.module"] = "application"
    elif "bits" in ch_lower:
        doc["event.module"] = "bits-client"
    elif "powershell" in ch_lower:
        doc["event.module"] = "powershell"

    # ECS host fields — every replayed EVTX event originates from a Windows source
    if computer:
        doc["host.name"] = computer
    doc["host.os.type"] = "windows"

    # PowerShell EID 4104 — promote script-block text to ECS field used by detection rules
    if eid == 4104:
        sbt = doc.get("winlog.event_data.ScriptBlockText", "")
        if sbt:
            doc["powershell.file.script_block_text"] = sbt

    # Sysmon EID 1 — promote process fields to ECS
    if doc.get("event.module") == "sysmon" and eid == 1:
        image = doc.get("winlog.event_data.Image", "")
        if image:
            doc["process.executable"] = image
            doc["process.name"] = ntpath.basename(image)
        cmd = doc.get("winlog.event_data.CommandLine", "")
        if cmd:
            doc["process.command_line"] = cmd

    return doc


def _session(user: str, password: str, verify: bool) -> requests.Session:
    s = requests.Session()
    if user:
        s.auth = (user, password)
    s.verify = verify
    return s


def bulk_index(
    docs: list,
    es_host: str,
    index: str,
    chunk_size: int = 500,
    session: requests.Session = None,
) -> tuple:
    """Send docs to ES using the bulk API. Returns (success_count, fail_count)."""
    if session is None:
        session = requests.Session()
    total_ok = 0
    total_fail = 0
    url = f"{es_host}/{index}/_bulk"
    headers = {"Content-Type": "application/x-ndjson"}

    for i in range(0, len(docs), chunk_size):
        chunk = docs[i : i + chunk_size]
        lines = []
        for doc in chunk:
            id_path = doc.get("evtx.relative_path") or doc.get("log.file.path", "")
            doc_id = hashlib.sha256(
                f"{id_path}:{doc.get('winlog.record_id', '')}".encode()
            ).hexdigest()
            lines.append(json.dumps({"index": {"_id": doc_id}}))
            lines.append(json.dumps(doc))
        body = "\n".join(lines) + "\n"

        try:
            resp = session.post(
                url, headers=headers, data=body.encode("utf-8"), timeout=30
            )
            resp.raise_for_status()
            result = resp.json()
            for item in result.get("items", []):
                action = item.get("index", {})
                if action.get("result") in ("created", "updated") or action.get(
                    "status"
                ) in (200, 201):
                    total_ok += 1
                else:
                    total_fail += 1
        except Exception as e:
            total_fail += len(chunk)
            print(f"  Bulk error on chunk {i}-{i + chunk_size}: {e}", file=sys.stderr)

    return total_ok, total_fail


def ensure_index(es_host: str, index: str, session: requests.Session = None) -> None:
    """Create index with basic mapping if it doesn't exist."""
    if session is None:
        session = requests.Session()
    url = f"{es_host}/{index}"
    resp = session.head(url, timeout=10)
    if resp.status_code == 404:
        mapping = {
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "winlog.event_id": {"type": "integer"},
                    "winlog.record_id": {"type": "keyword"},
                    # ECS identifier fields must be keyword to match winlogbeat-*, or
                    # dynamic mapping makes them `text` and aggregations fail with
                    # "Fielddata is disabled". CrowdSentinel's threat_hunt_search
                    # aggregates event.code / source.ip / destination.ip WITHOUT a
                    # .keyword suffix, so those must be keyword at the base. Fields it
                    # aggregates WITH .keyword (user.name, host.name, process.name,
                    # process.command_line) are left to dynamic text+keyword multifields.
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
        session.put(url, json=mapping, timeout=10)


def ingest_file(
    evtx_path: str,
    es_host: str,
    index: str,
    chunk_size: int,
    session: requests.Session = None,
    evtx_root: str = "",
) -> tuple:
    """Parse one EVTX file and bulk-index to ES. Returns (ok, fail, total_parsed)."""
    if session is None:
        session = requests.Session()
    docs = []
    try:
        parser = PyEvtxParser(evtx_path)
        for rec in parser.records_json():
            try:
                event = json.loads(rec["data"])
                doc = flatten_event(event, evtx_path)
                if evtx_root:
                    try:
                        doc["evtx.relative_path"] = str(
                            Path(evtx_path).relative_to(evtx_root)
                        )
                    except ValueError:
                        pass
                docs.append(doc)
            except Exception:
                pass
    except Exception as e:
        print(f"  Parse error {evtx_path}: {e}", file=sys.stderr)
        return 0, 0, 0

    if not docs:
        return 0, 0, 0

    ok, fail = bulk_index(docs, es_host, index, chunk_size, session)
    return ok, fail, len(docs)


def parse_args(argv=None, environ=None):
    """Command-line options; defaults come from `environ` (os.environ), never from one machine."""
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(
        description="Bulk ingest EVTX files into Elasticsearch"
    )
    parser.add_argument(
        "--evtx-dir",
        default=environ.get("EVTX_DIR") or None,
        help="Root directory of EVTX files (recursive); default: $EVTX_DIR",
    )
    parser.add_argument(
        "--es-host",
        default=default_es_host(environ),
        help="Elasticsearch base URL; default: first $ELASTICSEARCH_HOSTS entry, "
        f"else https://localhost:$RANGE_LPORT (RANGE_LPORT default {DEFAULT_RANGE_LPORT})",
    )
    parser.add_argument(
        "--es-user",
        default=environ.get("ELASTICSEARCH_USERNAME", ""),
        help="Elasticsearch username (blank = no auth); default: $ELASTICSEARCH_USERNAME",
    )
    parser.add_argument(
        "--es-password",
        default=environ.get("ELASTICSEARCH_PASSWORD", ""),
        help="Elasticsearch password; default: $ELASTICSEARCH_PASSWORD",
    )
    parser.add_argument(
        "--es-ca-verify",
        default=environ.get("VERIFY_CERTS") or "true",
        help="Verify TLS CA: 'true', 'false', or path to CA bundle; default: $VERIFY_CERTS, else true",
    )
    parser.add_argument("--index", default="evtx-attack-samples", help="ES index name")
    parser.add_argument(
        "--chunk-size", type=int, default=500, help="Bulk API chunk size"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Parse only, do not index"
    )
    args = parser.parse_args(argv)
    if not args.evtx_dir:
        parser.error(
            f"no EVTX directory: pass --evtx-dir DIR or set EVTX_DIR to a copy of {EVTX_SAMPLES_URL}"
        )
    args.es_host = args.es_host.rstrip("/")
    return args


def main():
    args = parse_args()

    # Resolve --es-ca-verify: "true"/"false" -> bool, anything else -> path string
    ca_verify_raw = args.es_ca_verify.lower()
    if ca_verify_raw == "true":
        ca_verify = True
    elif ca_verify_raw == "false":
        ca_verify = False
    else:
        ca_verify = args.es_ca_verify  # path to CA bundle

    sess = _session(args.es_user, args.es_password, ca_verify)

    evtx_dir = Path(args.evtx_dir)
    evtx_files = sorted(evtx_dir.rglob("*.evtx"))
    print(f"Found {len(evtx_files)} EVTX files under {evtx_dir}")

    if not evtx_files and not args.dry_run:
        print(
            f"ERROR: no .evtx files found under {evtx_dir} — check --evtx-dir path",
            file=sys.stderr,
        )
        sys.exit(1)

    if not args.dry_run:
        ensure_index(args.es_host, args.index, sess)

    total_ok = total_fail = total_parsed = total_files_with_events = 0

    for idx, evtx_path in enumerate(evtx_files, 1):
        rel = evtx_path.relative_to(evtx_dir)
        if args.dry_run:
            try:
                p = PyEvtxParser(str(evtx_path))
                count = sum(1 for _ in p.records_json())
                print(f"[{idx:3d}/{len(evtx_files)}] {rel}: {count} records")
                total_parsed += count
                if count > 0:
                    total_files_with_events += 1
            except Exception as e:
                print(f"[{idx:3d}/{len(evtx_files)}] {rel}: ERROR {e}")
        else:
            ok, fail, parsed = ingest_file(
                str(evtx_path),
                args.es_host,
                args.index,
                args.chunk_size,
                sess,
                evtx_root=str(evtx_dir),
            )
            total_ok += ok
            total_fail += fail
            total_parsed += parsed
            if parsed > 0:
                total_files_with_events += 1
            status = "OK" if ok > 0 else ("EMPTY" if parsed == 0 else "FAIL")
            print(f"[{idx:3d}/{len(evtx_files)}] {status:5s} {ok:6d} events  {rel}")

    print()
    print("=== SUMMARY ===")
    print(f"Files with events : {total_files_with_events}/{len(evtx_files)}")
    print(f"Total parsed      : {total_parsed}")
    if not args.dry_run:
        print(f"Indexed OK        : {total_ok}")
        print(f"Index failures    : {total_fail}")
        print(f"Index: {args.index}")
        if total_fail > 0:
            sys.exit(1)


if __name__ == "__main__":
    main()
