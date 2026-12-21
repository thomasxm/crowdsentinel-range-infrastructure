#!/usr/bin/env python3
"""Plant CEF logs into the range Elasticsearch (the 'seed' step).

A parameterized port of the DEFCON ssh_analysis/ingest.py: parse a CEF file
(e.g. ssh.cef — Cowrie SSH honeypot) and bulk-index it so CrowdSentinel can hunt it.
Connection comes from env (never hardcoded): ELASTICSEARCH_HOSTS / _USERNAME / _PASSWORD,
VERIFY_CERTS. Run it against the SSM tunnel (https://localhost:9200).

  ELASTICSEARCH_HOSTS=https://localhost:9200 ELASTICSEARCH_USERNAME=elastic \\
  ELASTICSEARCH_PASSWORD=... VERIFY_CERTS=false \\
  python3 ingest_cef.py --file /path/to/ssh.cef --index cef-ssh
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
import urllib.error
import ssl
from datetime import datetime, timezone

CEF_RE = re.compile(
    r"CEF:(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)"
)
EXT_RE = re.compile(r"(\w+)=([^ ]+(?:\s+(?!\w+=)[^ ]+)*)")


def parse_cef(line: str) -> dict | None:
    m = CEF_RE.match(line)
    if not m:
        return None
    doc = {
        "cef.version": m.group(1),
        "device.vendor": m.group(2),
        "device.product": m.group(3),
        "device.version": m.group(4),
        "event.code": m.group(5),
        "event.action": m.group(6),
        "severity": m.group(7),
        "agent.type": "cef-ingest",
    }
    for k, v in EXT_RE.findall(m.group(8)):
        doc[k] = v.strip()
    for tf in ("startTime", "endTime", "rt"):
        if tf in doc:
            try:
                doc["@timestamp"] = (
                    datetime.strptime(doc[tf], "%b %d %Y %H:%M:%S")
                    .replace(tzinfo=timezone.utc)
                    .isoformat()
                )
                break
            except ValueError:
                pass
    return doc


def es_request(
    method: str, url: str, user: str, pw: str, body: bytes | None, verify: bool
) -> tuple[int, bytes]:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, data=body, method=method)
    import base64

    req.add_header(
        "Authorization", "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
    )
    if body:
        req.add_header("Content-Type", "application/x-ndjson")
    try:
        with urllib.request.urlopen(req, context=ctx) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


# Keyword mappings so CrowdSentinel's term aggregations work (text fields can't be
# aggregated — same fielddata trap as winlogbeat without `winlogbeat setup`).
INDEX_MAPPING = json.dumps(
    {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "event": {
                    "properties": {
                        "code": {"type": "keyword"},
                        "action": {"type": "keyword"},
                    }
                },
                "device": {
                    "properties": {
                        "product": {"type": "keyword"},
                        "vendor": {"type": "keyword"},
                        "version": {"type": "keyword"},
                    }
                },
                "severity": {"type": "keyword"},
                "src": {"type": "keyword"},
                "dst": {"type": "keyword"},
                "spt": {"type": "keyword"},
                "dpt": {"type": "keyword"},
                "suser": {"type": "keyword"},
                "externalId": {"type": "keyword"},
                "destinationHostName": {"type": "keyword"},
                "sourceHostName": {"type": "keyword"},
                "agent": {"properties": {"type": {"type": "keyword"}}},
            }
        }
    }
)


def ensure_index(host, user, pw, verify, index) -> None:
    code, _ = es_request(
        "PUT", f"{host}/{index}", user, pw, INDEX_MAPPING.encode(), verify
    )
    print(f"  index {index}: {'created' if code == 200 else 'exists/PUT ' + str(code)}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--index", default="cef-ssh")
    ap.add_argument("--batch", type=int, default=5000)
    args = ap.parse_args()

    host = (
        os.environ.get("ELASTICSEARCH_HOSTS", "https://localhost:9200")
        .split(",")[0]
        .rstrip("/")
    )
    user = os.environ.get("ELASTICSEARCH_USERNAME", "elastic")
    pw = os.environ.get("ELASTICSEARCH_PASSWORD", "")
    verify = os.environ.get("VERIFY_CERTS", "false").lower() == "true"
    if not pw:
        print("ELASTICSEARCH_PASSWORD not set", file=sys.stderr)
        return 2

    print(f"Reading {args.file} -> {host}/{args.index}")
    ensure_index(host, user, pw, verify, args.index)
    total = 0
    batch: list[dict] = []

    def flush(b: list[dict]) -> int:
        if not b:
            return 0
        ndjson = "".join(
            json.dumps({"index": {"_index": args.index}}) + "\n" + json.dumps(d) + "\n"
            for d in b
        )
        code, raw = es_request(
            "POST", f"{host}/_bulk?refresh=wait_for", user, pw, ndjson.encode(), verify
        )
        if code != 200:
            print(f"  bulk error {code}: {raw[:200]!r}", file=sys.stderr)
            return 0
        res = json.loads(raw)
        return sum(
            1 for it in res.get("items", []) if not it.get("index", {}).get("error")
        )

    with open(args.file, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            doc = parse_cef(line.strip())
            if doc:
                batch.append(doc)
            if len(batch) >= args.batch:
                total += flush(batch)
                print(f"  ingested {total}")
                batch = []
    total += flush(batch)

    code, raw = es_request("GET", f"{host}/{args.index}/_count", user, pw, None, verify)
    count = json.loads(raw).get("count", "?") if code == 200 else "?"
    print(f"Done. ingested={total}  docs in {args.index}={count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
