"""Range map and posture: normalising findings, matching them to plants, paging the CLI."""

import json

import pytest

from range_tools import rangemap as rm
from range_tools import rangemap_collect as rc
from range_tools import rangemap_posture as rpo


def _finding(
    state, check, obj, title, last_seen="2026-12-06T22:00:00Z", layer="integrity"
):
    return {"posture": {"fingerprint": "abcdef0123456789", "state": state, "layer": layer, "check_id": check,
                        "last_seen": last_seen, "untrusted": {"title": title}},
            "package": {"name": obj}}  # fmt: skip


SEEN = rpo._epoch("2026-12-06T22:00:00Z")


@pytest.fixture(scope="module")
def plants():
    return {p["id"]: p for p in rm.load_inventory()["plants"]}


def test_normalise_keeps_what_the_map_shows():
    f = rpo.normalise(
        _finding(
            "open", "triage.uid0_account", "svcmaint", "account svcmaint has user id 0"
        )
    )
    assert f == {"fingerprint": "abcdef012345", "state": "open", "layer": "integrity", "check": "triage.uid0_account",
                 "object": "svcmaint", "title": "account svcmaint has user id 0", "last_seen": SEEN}  # fmt: skip
    vuln = rpo.normalise({"posture": {"state": "open", "layer": "os_packages"}, "vulnerability": {"id": "CVE-2025-1"},
                          "package": {"name": "curl"}})  # fmt: skip
    assert (vuln["check"], vuln["title"], vuln["last_seen"]) == (
        "CVE-2025-1",
        "CVE-2025-1",
        None,
    )


def test_matchers_add_os_packages_for_outdated_package_plants(plants):
    assert {"layer": "os_packages", "object": "curl"} in rpo.matchers_for(plants["L01"])
    assert rpo.matchers_for(plants["L07"])[0] == {
        "check": "triage.sudo_root_rule",
        "object": "%developers",
    }


@pytest.mark.parametrize(
    ("matcher", "expected"),
    [
        ({"check": "triage.uid0_account", "object": "svcmaint"}, True),
        ({"check": "triage.uid0_account", "object": "svcmaint2"}, False),
        (
            {"check": "triage.uid0"},
            False,
        ),  # a check id matches exactly (or before a colon), not by prefix
        ({"text": "user id 0"}, True),
        ({"text": "svcmaint", "layer": "os_packages"}, False),
    ],
)
def test_finding_matches(matcher, expected):
    f = rpo.normalise(
        _finding(
            "open", "triage.uid0_account", "svcmaint", "account svcmaint has user id 0"
        )
    )
    assert rpo.finding_matches(matcher, f) is expected
    lynis = rpo.normalise(
        _finding("open", "lynis.AUTH-9204:c04a1f0d", None, "Multiple users with UID 0")
    )
    assert rpo.finding_matches({"check": "lynis.AUTH-9204"}, lynis)


def test_plant_posture_states_and_the_since_cut(plants):
    l08 = plants["L08"]
    found = [rpo.normalise(_finding("fixed", "triage.uid0_account", "svcmaint", "uid 0")),
             rpo.normalise(_finding("open", "triage.weak_password_hash", "opsadmin", "DES hash")),
             rpo.normalise(_finding("open", "triage.account_no_password", "helpdesk", "no password", last_seen="2026-11-01T00:00:00Z"))]  # fmt: skip
    result = rpo.plant_posture(l08, found, since=SEEN - 60)
    assert (
        result["state"] == "open" and result["count"] == 2
    )  # the November finding is an older box's
    assert result["findings"][0]["state"] == "open"
    assert rpo.plant_posture(l08, found[:1], since=None)["state"] == "fixed"
    assert rpo.plant_posture(l08, [], since=None) == {
        "state": "not_reported",
        "count": 0,
        "findings": [],
    }
    excepted = [
        rpo.normalise(_finding("accepted", "triage.uid0_account", "svcmaint", "uid 0"))
    ]
    assert rpo.plant_posture(l08, excepted, since=None)["state"] == "excepted"
    assert (
        rpo.plant_posture(
            {"id": "X", "artefacts": [{"kind": "exists", "path": "/x"}]}, found, None
        )
        is None
    )


def test_fetch_findings_pages_through_the_cli(monkeypatch):
    calls = []
    pages = {"0": {"findings": [_finding("open", "a", "x", "t")] * 2, "returned": 2, "total": 3},
             "2": {"findings": [_finding("fixed", "b", "y", "t")], "returned": 1, "total": 3}}  # fmt: skip

    def fake(cmd, timeout, stdin=None):
        calls.append(cmd)
        if "os_packages" in cmd:
            return json.dumps({"findings": [], "returned": 0, "total": 0})
        return json.dumps(pages[cmd[cmd.index("--offset") + 1]])

    monkeypatch.setattr(rc, "run", fake)
    found = rpo.fetch_findings("ubuntu2404")
    assert [f["check"] for f in found] == ["a", "a", "b"]
    assert (
        calls[0][:5] == [rpo.POSTURE_CLI, "posture", "findings", "list", "--host"]
        and "--all-states" in calls[0]
    )
    assert len(calls) == 3 and calls[-1][-1] == "json"


def test_fetch_findings_reports_output_that_is_not_json(monkeypatch):
    monkeypatch.setattr(rc, "run", lambda cmd, timeout, stdin=None: "Traceback ...")
    with pytest.raises(rc.CollectError, match="not JSON"):
        rpo.fetch_findings("ubuntu2404")
