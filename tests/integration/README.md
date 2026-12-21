# Integration tests (Tier 4 — gated, costs AWS)

Added in **Phase 1+**. These run only in the gated `integration` workflow against a
real, ephemeral range, then always tear it down. They will use `boto3` +
`elasticsearch-py` (the `integration` dependency group) to assert:

1. **Infra liveness** — instances `running`, status checks `ok`, reachable via SSM.
2. **Agent presence** — Sysmon/Winlogbeat/Auditbeat services active (via SSM Run Command).
3. **Telemetry lands** — `winlogbeat-*` / `auditbeat-*` populated with real events.
4. **End-to-end detection (money test)** — run an Atomic test carrying a unique
   sentinel, poll ES for that sentinel (backoff + `_refresh`), then assert
   `crowdsentinel detect`/`hunt` flags the planted technique.

Nothing here runs in the free PR pipeline.
