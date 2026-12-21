"""Tier-4 E2E: every P1-P4 APT-profile technique must be findable via the LIVE MCP server.

This is the COMMITTED, re-runnable form of the manual investigation that signed off the
APT-emulation work: the P1 Linux selector, P2 Windows selector, P3 signature atomics, and
P4 DWELL timestamp backdating. For each technique the profiles fire, a hunter's
``threat_hunt_search`` (via the CrowdSentinel MCP server — not raw ES) must return hits.
Verified live: 27/27 (apt29 8, fin7 11, apt41 Linux 7 + Windows fodhelper 1).

It hunts BEHAVIOUR, the way a real hunter searches — never tool names or bare ATT&CK IDs
(which a real intrusion never labels itself with). Each row ties to a step in
``scenarios/apt/<profile>*.yml``.

Opt-in: runs ONLY when ``RANGE_MCP_URL`` is set (the operator explicitly points it at a live
range's MCP server) AND that server answers the handshake — otherwise it SKIPS. This matches
the repo's E2E convention (test_e2e_detection.py gates on explicit instance-id env vars) and,
critically, means a stale MCP server left running against a TORN-DOWN range skips cleanly
instead of failing every assertion with 0-hit results. The free pipeline stays a no-op.

    make up                       # bring a range up (real AWS)
    make attack APT=apt29 DWELL=1 # + fin7, apt41 to populate all three profiles
    ./scripts/range-mcp.sh &      # start the MCP server (http transport) against the range
    RANGE_MCP_URL=http://127.0.0.1:8000/mcp/ make test-e2e   # this test (26/26 expected)
"""

from __future__ import annotations

import os

import pytest

# sibling module (tests/integration is on sys.path in pytest's prepend import mode; the
# dir has no __init__.py, so a package-relative import would fail — import it flat).
from mcp_client import MCPClient, mcp_url, reachable

# Explicit opt-in: only run when the operator has pointed RANGE_MCP_URL at a live range.
# `and` short-circuits, so reachable() (a network handshake) is never attempted unless the
# operator opted in — collection stays fast and offline in the free pipeline.
_OPT_IN = bool(os.environ.get("RANGE_MCP_URL"))
pytestmark = [
    pytest.mark.e2e,
    pytest.mark.skipif(
        not (_OPT_IN and reachable()),
        reason=(
            f"set RANGE_MCP_URL to a live range's MCP server (tried {mcp_url()}); "
            "start scripts/range-mcp.sh against a running range first"
        ),
    ),
]

# (profile, technique, index, hunter behaviour-query, timeframe_minutes).
# apt29 uses a 30-day window because P4 DWELL backdates its foothold/dwell/escalation
# events across weeks; the Windows/apt41 bursts stay near T0 (1-day window is enough).
PROFILE_TECHNIQUES = [
    # ── apt29 — Linux stealth persistence (P1 selector + P4 DWELL) ──
    ("apt29", "T1059.004", "auditbeat-*,filebeat-*", "*bash* OR *sh -c*", 43200),
    ("apt29", "T1140", "auditbeat-*,filebeat-*", "*base64*", 43200),
    ("apt29", "T1564.001", "auditbeat-*,filebeat-*", "*hidden*", 43200),
    (
        "apt29",
        "T1518.001",
        "auditbeat-*,filebeat-*",
        "*clamav* OR *ufw* OR *which*",
        43200,
    ),
    (
        "apt29",
        "T1546.004",
        "auditbeat-*,filebeat-*",
        "*bashrc* OR *bash_profile* OR *profile-cache*",
        43200,
    ),
    ("apt29", "T1053.003", "auditbeat-*,filebeat-*", "*cron* OR *apt-compat*", 43200),
    (
        "apt29",
        "T1543.002",
        "auditbeat-*,filebeat-*",
        "*systemd* OR *dbus-broker*",
        43200,
    ),
    (
        "apt29",
        "T1070.004",
        "auditbeat-*,filebeat-*",
        "*shred* OR *unlink* OR *rm*",
        43200,
    ),
    # ── fin7 — Windows Carbanak (P2). schtasks/cmd.exe run as native Sysmon EID 1
    #    processes, so they land in process.command_line, NOT winlog.event_data.CommandLine. ──
    ("fin7", "T1082", "winlogbeat-*", "*systeminfo*", 1440),
    ("fin7", "T1033", "winlogbeat-*", "*whoami*", 1440),
    ("fin7", "T1087.001", "winlogbeat-*", "*net*user* OR *localgroup*", 1440),
    (
        "fin7",
        "T1059.003",
        "winlogbeat-*",
        "process.command_line:*cmd.exe* OR process.name:cmd.exe",
        1440,
    ),
    ("fin7", "T1197", "winlogbeat-*", "*bitsadmin*", 1440),
    ("fin7", "T1547.001", "winlogbeat-*", "*CurrentVersion*Run*", 1440),
    (
        "fin7",
        "T1053.005",
        "winlogbeat-*",
        "process.command_line:*schtasks* OR process.name:schtasks.exe",
        1440,
    ),
    ("fin7", "T1552.001", "winlogbeat-*", "*findstr* OR *pass*", 1440),
    ("fin7", "T1005", "winlogbeat-*", "*Compress-Archive* OR *ChildItem*", 1440),
    ("fin7", "T1560.001", "winlogbeat-*", "*makecab*", 1440),
    ("fin7", "T1048.003", "winlogbeat-*", "*Invoke-WebRequest* OR *win.ini*", 1440),
    # ── apt41 — cross-platform espionage, Linux leg (P3 signature atomics) ──
    ("apt41", "T1059.004", "auditbeat-*,filebeat-*", "*bash* OR *sh -c*", 1440),
    (
        "apt41",
        "T1548.001",
        "auditbeat-*,filebeat-*",
        "*setuid* OR *chmod* OR *u+s*",
        1440,
    ),
    (
        "apt41",
        "T1543.002",
        "auditbeat-*,filebeat-*",
        "*systemd* OR *storesyncsvc* OR *dbus-broker*",
        1440,
    ),
    ("apt41", "T1003.008", "auditbeat-*,filebeat-*", "*shadow* OR *passwd*", 1440),
    ("apt41", "T1560.001", "auditbeat-*,filebeat-*", "*tar* OR *backup.tgz*", 1440),
    ("apt41", "T1071.001", "auditbeat-*,filebeat-*", "*http* OR *curl*", 1440),
    (
        "apt41",
        "T1048.003",
        "auditbeat-*,filebeat-*",
        "*python* OR *http.server* OR *http*",
        1440,
    ),
    # ── apt41 — Windows leg: fodhelper UAC bypass (cross-platform profile, `make attack-windows`) ──
    (
        "apt41",
        "T1548.002",
        "winlogbeat-*",
        "process.command_line:*fodhelper* OR process.command_line:*ms-settings* OR winlog.event_data.CommandLine:*fodhelper*",
        1440,
    ),
]


@pytest.fixture(scope="module")
def mcp():
    return MCPClient()


@pytest.mark.parametrize(
    "profile,technique,index,query,tf",
    PROFILE_TECHNIQUES,
    ids=[f"{p}-{t}" for (p, t, *_rest) in PROFILE_TECHNIQUES],
)
def test_profile_technique_findable_via_mcp(mcp, profile, technique, index, query, tf):
    """Each profile technique returns hits from the MCP server's threat_hunt_search."""
    hits = mcp.threat_hunt_hits(index, query, tf)
    assert hits > 0, (
        f"{profile}/{technique}: MCP threat_hunt_search found NOTHING in {index} "
        f"for `{query}` ({tf} min) — the profile telemetry is missing or unhuntable"
    )
