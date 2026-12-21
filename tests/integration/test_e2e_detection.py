"""Tier-4 end-to-end "money test" (GATED — real AWS, runs only in integration.yml).

Flow: SSM-trigger the T1059.001 scenario (sentinel-bearing encoded PowerShell) on the
Windows host -> wait for the 4104 event to land in Elasticsearch -> reach ES from the
runner via an SSM port-forward -> assert `crowdsentinel hunt` returns it and maps T1059.001.

Skips cleanly when the AWS/range env is absent, so `pytest tests/integration` is a no-op
in the free pipeline. The detection half is also proven locally (see the Phase-4 smoke).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time

import pytest

REGION = os.environ.get("AWS_REGION", "us-east-1")
WIN_ID = os.environ.get("WINDOWS_INSTANCE_ID")
SIEM_ID = os.environ.get("SIEM_INSTANCE_ID")
ES_PASSWORD = os.environ.get("ES_PASSWORD")
SENTINEL = os.environ.get("RANGE_SENTINEL", "CSRSENTINELT1059001")
INDEX = os.environ.get("RANGE_INDEX", "winlogbeat-*")

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.skipif(
        not (WIN_ID and SIEM_ID and ES_PASSWORD),
        reason="gated E2E: requires WINDOWS_INSTANCE_ID, SIEM_INSTANCE_ID, ES_PASSWORD (real range)",
    ),
]


def _ssm_run(
    boto3, document: str, instance_id: str, commands: list[str], timeout: int = 600
) -> str:
    ssm = boto3.client("ssm", region_name=REGION)
    cmd = ssm.send_command(
        InstanceIds=[instance_id],
        DocumentName=document,
        Parameters={"commands": commands},
        TimeoutSeconds=timeout,
    )["Command"]["CommandId"]
    waiter = ssm.get_waiter("command_executed")
    try:
        waiter.wait(
            CommandId=cmd,
            InstanceId=instance_id,
            WaiterConfig={"Delay": 6, "MaxAttempts": timeout // 6},
        )
    except Exception:
        pass
    inv = ssm.get_command_invocation(CommandId=cmd, InstanceId=instance_id)
    if inv["Status"] != "Success":
        pytest.fail(
            f"SSM command on {instance_id} failed: {inv['Status']}\n{inv.get('StandardErrorContent', '')}"
        )
    return inv.get("StandardOutputContent", "")


def test_t1059_001_detected_end_to_end():
    boto3 = pytest.importorskip("boto3")

    # 1. Trigger the scenario on the Windows host (carries the unique sentinel).
    #    attack-tools.ps1 lives where the provisioning bundle was copied (C:\range\windows).
    _ssm_run(
        boto3,
        "AWS-RunPowerShellScript",
        WIN_ID,
        [
            r". C:\range\windows\attack-tools.ps1",
            f"Invoke-RangeScenario -Sentinel {SENTINEL}",
        ],
    )

    # 2. Wait for the 4104 script-block event (with the sentinel) to land in ES.
    #    Queried on the SIEM host itself (ES is local there) to avoid needing a tunnel yet.
    #    The host fetches the ES password from SSM at runtime, so the credential never
    #    appears in the command string (and never in SSM run-command logs).
    query = json.dumps(
        {"query": {"match_phrase": {"powershell.file.script_block_text": SENTINEL}}}
    )
    # The SIEM host runs this in a fresh shell, so set the region explicitly (review P2).
    fetch_pw = (
        f"pw=$(aws ssm get-parameter --region {REGION} --name /crowdsentinel-range/es_password "
        "--with-decryption --query Parameter.Value --output text); "
    )
    landed = False
    for _ in range(20):
        out = _ssm_run(
            boto3,
            "AWS-RunShellScript",
            SIEM_ID,
            [
                fetch_pw
                + f"curl -sk -u \"elastic:$pw\" 'https://localhost:9200/{INDEX}/_refresh' >/dev/null; "
                + f"curl -sk -u \"elastic:$pw\" 'https://localhost:9200/{INDEX}/_count' "
                + f"-H 'Content-Type: application/json' -d '{query}'"
            ],
        )
        # Only a POSITIVE count means it landed; a missing index / auth error / any other
        # response without a count is retryable, not success (review P2).
        m = re.search(r'"count"\s*:\s*(\d+)', out)
        if m and int(m.group(1)) > 0:
            landed = True
            break
        time.sleep(15)
    assert landed, f"sentinel {SENTINEL} never landed in {INDEX}"

    # 3. Reach ES from the runner via an SSM port-forward, then assert CrowdSentinel
    #    hunts the planted event and classifies it as T1059.001 (the money test).
    pf = subprocess.Popen(
        [
            "aws",
            "ssm",
            "start-session",
            "--region",
            REGION,
            "--target",
            SIEM_ID,
            "--document-name",
            "AWS-StartPortForwardingSession",
            "--parameters",
            '{"portNumber":["9200"],"localPortNumber":["9200"]}',
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(8)  # let the tunnel establish
        env = {
            **os.environ,
            "ELASTICSEARCH_HOSTS": "https://localhost:9200",
            "ELASTICSEARCH_USERNAME": "elastic",
            "ELASTICSEARCH_PASSWORD": ES_PASSWORD,
            "VERIFY_CERTS": "false",
        }
        res = subprocess.run(
            [
                "crowdsentinel",
                "hunt",
                f"powershell.file.script_block_text:{SENTINEL}",
                "-i",
                INDEX,
                "-o",
                "json",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )
        assert res.returncode == 0, f"crowdsentinel hunt failed: {res.stderr}"
        blob = res.stdout
        assert SENTINEL in blob or '"total_hits": 0' not in blob, (
            "hunt returned no hits for the sentinel"
        )
        assert "T1059.001" in blob, "CrowdSentinel did not map the event to T1059.001"
    finally:
        pf.terminate()
