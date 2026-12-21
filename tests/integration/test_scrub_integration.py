"""Tier-2 integration: the auto-scrub deletes ONLY rig telemetry against a REAL Elasticsearch.

Validates `scrub_attack_telemetry.build_query()` end-to-end against a Testcontainers ES: seed a
mix of rig events (incl. the P3 SysCacheSvc binary) and genuine technique events, run the scrub
delete-by-query, and assert only the rig is gone while genuine technique telemetry survives —
the exact contract a unit test can only mock. Skips cleanly when Docker/testcontainers are absent.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.integration


def _scrub():
    spec = importlib.util.spec_from_file_location(
        "scrub_mod", REPO / "scripts" / "scrub_attack_telemetry.py"
    )
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_scrub_deletes_only_rig_keeps_genuine(es):
    base, sess = es
    scrub = _scrub()
    idx = "auditbeat-itest"

    # The scrub's wildcard markers (e.g. *Invoke-AtomicTest*) only match on KEYWORD fields —
    # exactly what the range's ECS/Beats index templates provide. Create the index with keyword
    # mappings so this test faithfully mirrors that contract (dynamic mapping would analyse the
    # fields to `text`, splitting `Invoke-AtomicTest` on the hyphen and silently under-matching).
    mapping = {
        "mappings": {
            "properties": {
                "process": {
                    "properties": {
                        "command_line": {"type": "keyword"},
                        "args": {"type": "keyword"},
                        "title": {"type": "keyword"},
                        "executable": {"type": "keyword"},
                    }
                },
                "file": {"properties": {"path": {"type": "keyword"}}},
            }
        }
    }
    assert sess.request("PUT", f"{base}/{idx}", json=mapping).status_code == 200

    docs = [
        # rig: the renamed PurpleSharp binary (P3 bug #4) — must be deleted (path marker)
        {
            "process": {
                "executable": r"C:\ProgramData\Microsoft\Windows\Caches\SysCacheSvc.exe",
                "command_line": "SysCacheSvc.exe /t T1057 /c 1",
            }
        },
        # rig: the ART runner — must be deleted (cmdline marker)
        {"process": {"command_line": "Invoke-AtomicTest T1003.008"}},
        # genuine technique — must SURVIVE
        {"process": {"command_line": "cat /etc/shadow"}},
    ]
    for i, doc in enumerate(docs):
        r = sess.request("PUT", f"{base}/{idx}/_doc/{i}?refresh=true", json=doc)
        assert r.status_code in (200, 201), r.text

    # run the real scrub delete query
    resp = sess.request(
        "POST",
        f"{base}/{idx}/_delete_by_query?refresh=true",
        json={"query": scrub.build_query()},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["deleted"] == 2  # both rig docs removed

    # exactly the genuine technique doc survives
    count = sess.request("GET", f"{base}/{idx}/_count").json()["count"]
    assert count == 1
    hits = sess.request("GET", f"{base}/{idx}/_search", json={"size": 10}).json()
    assert "shadow" in json.dumps(hits)
    assert "SysCacheSvc" not in json.dumps(hits)  # the P3 rig tell is gone
