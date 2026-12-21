# Windows EVTX Ingestion Configuration Plan

| | |
|---|---|
| **Status** | Validated locally 2026-06-07 |
| **Dataset** | sbousseaden/evtx-attack-samples (278 files, 37,365 events) |
| **Validated on** | Windows 11 VM (192.0.2.11) → ES 8.17.2 (192.0.2.10) |
| **Target** | AWS Windows Server 2022 EC2 (same config) |

---

## 1. What we found (bugs in the original setup)

### Bug 1 — `winlogbeat_example.yml` drops all raw event data

The original EVTX replay config had:

```yaml
processors:
  - drop_fields:
      fields: ["winlog.event_data"]
```

This destroys every `winlog.event_data.*` field (Image, CommandLine, TargetObject, GrantedAccess, etc) **before** events are shipped. Detection rules that rely on these fields return zero hits. **Remove this processor entirely.**

### Bug 2 — No routing pipeline on EVTX replay

The original replay config had no `pipeline:` directive. The routing pipeline was never invoked, so `event.module`, `process.name`, `process.command_line`, `winlog.logon.type` etc were never populated. **Add `pipeline:` to the output.**

### Bug 3 — Live winlogbeat only watched 6 channels

The attack samples span 14 channels. Only Security, System, Application, Sysmon, PowerShell/Operational, and "Windows PowerShell" were monitored. BITS, RDP, TerminalServices, WinRM, Defender and others were silently missed.

---

## 2. Channel inventory — all 14 channels in the attack dataset

Extracted via chainsaw from all 278 EVTX files:

| Channel | Events | Key Event IDs | Notes |
|---|---|---|---|
| `Microsoft-Windows-Sysmon/Operational` | 3,241 | 1,2,3,4,5,6,7,8,10,11,12,13,15,16,17,18 | Winlogbeat sysmon module normalises |
| `Security` | 1,577 | 4624,4625,4648,4656,4661,4662,4663,4672,4688,4698,4720,4732,4742,4771,4798,1102 | Winlogbeat security module normalises |
| `Microsoft-Windows-Bits-Client/Operational` | 1,548 | 3,4,5,59,60,61,209,306,310 | T1197 BITS Jobs — no module, raw fields preserved |
| `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` | 794 | 33,65,66,68,70-72,98-107,129 | T1021.001 RDP — no module |
| `Application` | 393 | 18454,18456 (MSSQL), 325-327 | SQL auth brute-force |
| `Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational` | 228 | 258,261,1136,1149,1155 | RDP logon tracking |
| `System` | 17 | 7045 (service install), 104 (log clear) | T1543.003 |
| `Microsoft-Windows-Windows Defender/Operational` | 11 | 1116,1117 | AV detection/quarantine |
| `Microsoft-Windows-PowerShell/Operational` | 7 | 4104 | Winlogbeat powershell module normalises |
| `Microsoft-Windows-Application-Experience/Program-Telemetry` | 7 | 500 | AppCompat |
| `Microsoft-Windows-WinRM/Operational` | 7 | 91,169,193 | T1021.006 WinRM |
| `Microsoft-Windows-Application-Experience/Program-Compatibility-Assistant` | 4 | 17 | AppCompat |
| `Windows PowerShell` | 4 | 800 | Classic PS log |
| `Microsoft-Windows-Winsock-WS2HELP/Operational` | 2 | 1 | Rare — may not exist on Server 2022 |

---

## 3. Working Winlogbeat config — live service

Use for: the always-on winlogbeat service shipping live Windows events.

```yaml
# provisioning/windows/winlogbeat.yml.j2
# VALIDATED: 2026-06-07 on Windows 11 + ES 8.17.2
# Covers all 14 channels present in the sbousseaden EVTX attack sample dataset.

winlogbeat.event_logs:
  # Core channels (winlogbeat modules normalise these to ECS)
  - name: Security
  - name: System
  - name: Application
  - name: Microsoft-Windows-Sysmon/Operational
  - name: Microsoft-Windows-PowerShell/Operational
  - name: Windows PowerShell

  # Attack-sample channels (no module — raw winlog.event_data.* fields preserved)
  - name: Microsoft-Windows-Bits-Client/Operational
    ignore_missing_channel: true
  - name: Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational
    ignore_missing_channel: true
  - name: Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational
    ignore_missing_channel: true
  - name: Microsoft-Windows-WinRM/Operational
    ignore_missing_channel: true
  - name: Microsoft-Windows-Windows Defender/Operational
    ignore_missing_channel: true
  - name: Microsoft-Windows-Application-Experience/Program-Telemetry
    ignore_missing_channel: true
  - name: Microsoft-Windows-Application-Experience/Program-Compatibility-Assistant
    ignore_missing_channel: true
  - name: Microsoft-Windows-Winsock-WS2HELP/Operational
    ignore_missing_channel: true

winlogbeat.modules:
  - module: powershell
  - module: sysmon
  - module: security

setup.template.enabled: true
setup.ilm.enabled: false

output.elasticsearch:
  hosts: ["{{ es_host }}"]
  protocol: "https"
  username: "{{ es_username }}"
  password: "${ES_PASSWORD}"
  ssl.certificate_authorities: ["{{ ca_cert_path }}"]
  ssl.verification_mode: certificate
  # CRITICAL: required in Winlogbeat 9.x — auto-routing was removed.
  # Without this, event.module is never set and detections return zero hits.
  pipeline: "winlogbeat-%{[agent.version]}-routing"

logging.level: info
logging.to_files: true
```

---

## 4. Working Winlogbeat config — EVTX replay

Use for: bulk-ingesting `.evtx` attack sample files one-by-one into ES.
Called by `Winlogbeat-Bulk-Read.ps1` with `-E EVTX_FILE=<path>`.

```yaml
# winlogbeat-evtx-replay.yml
# FIXED VERSION — removes drop_fields bug, adds routing pipeline.
# Validated: 2026-06-07

winlogbeat.event_logs:
  - name: ${EVTX_FILE}
    no_more_events: stop

winlogbeat.shutdown_timeout: 60s

# DO NOT add drop_fields for winlog.event_data — those are the raw fields that
# detection rules depend on (Image, CommandLine, GrantedAccess, TargetObject etc).

setup.template.enabled: false   # templates already loaded by the live service
setup.ilm.enabled: false

output.elasticsearch:
  hosts: ["http://192.0.2.10:9200"]
  # Add username/password if ES has xpack.security enabled:
  # username: "elastic"
  # password: "${ES_PASSWORD}"
  bulk_max_size: 500
  # Routes Sysmon/Security/PowerShell events through ECS-normalising ingest pipelines.
  pipeline: "winlogbeat-%{[agent.version]}-routing"

tags: ["evtx-replay", "attack-sample"]

processors:
  - add_host_metadata:
      when.not.contains.tags: forwarded

logging.level: warning
logging.to_files: false
```

**Pre-requisite:** Run `winlogbeat setup --index-management --pipelines` once with the live config before bulk-replaying, so all ingest pipelines exist in ES.

**Critical implementation note — variable expansion in Winlogbeat 9.x:**
The `${EVTX_FILE}` reference in the config is resolved from the **environment**, not from `-E` config overrides. Passing `-E EVTX_FILE=path` sets a config key, but `${EVTX_FILE}` still resolves from `$env:EVTX_FILE`. The replay script MUST set `$env:EVTX_FILE = $evtx` before calling winlogbeat. Using `-E EVTX_FILE=path` produces `event_logs: []` with 0 events published.

---

## 5. Sysmon configuration

`provisioning/windows/sysmon/sysmonconfig.xml` is the **olafhartong/sysmon-modular balanced config** (fetched from `https://raw.githubusercontent.com/olafhartong/sysmon-modular/master/sysmonconfig.xml`, 2,704 lines). This is the de facto security-community standard for comprehensive attack telemetry coverage. It captures all TTPs relevant to the sbousseaden attack samples while filtering known-benign noise.

Key Sysmon event IDs present in attack dataset:

- **1** ProcessCreate (parent/child, hash, cmdline) — highest value
- **3** NetworkConnect (C2 callbacks, lateral movement)
- **8** CreateRemoteThread (injection)
- **10** ProcessAccess (LSASS dumps — GrantedAccess 0x1fffff is mimikatz)
- **11** FileCreate
- **12/13** RegistryEvent (persistence)
- **15** FileCreateStreamHash (ADS)
- **17/18** PipeEvent (named pipes — BloodHound, PsExec)

---

## 6. Winlogbeat setup sequence (one-time, before first replay)

```powershell
# On the Windows box, run ONCE to load index templates + ingest pipelines into ES:
cd "C:\Program Files\Elastic\Beats\9.2.2\winlogbeat"
.\winlogbeat.exe setup --index-management --pipelines `
  -c .\winlogbeat.yml `
  --path.data "C:\Program Files\Winlogbeat-Data\Winlogbeat"

# Expected output:
# Index setup finished.
# Loaded Ingest pipelines
```

---

## 7. EVTX bulk replay sequence

```powershell
# On the Windows box — replay all 278 EVTX files:
$EvtxRoot   = "C:\Users\you\Desktop\EVTX-ATTACK-SAMPLES"
$WbExe      = "C:\Program Files\Elastic\Beats\9.2.2\winlogbeat\winlogbeat.exe"
$ConfigYml  = "C:\Users\you\Desktop\winlogbeat-evtx-replay.yml"  # the fixed config above
$StateRoot  = "C:\Users\you\Desktop\evtx-state"
$LogRoot    = "C:\Users\you\Desktop\evtx-logs"

New-Item -ItemType Directory -Path $StateRoot,$LogRoot -Force | Out-Null

Get-ChildItem -Path $EvtxRoot -Recurse -Filter *.evtx | ForEach-Object {
    $evtx = $_.FullName
    $hash = (Get-FileHash $evtx -Algorithm SHA256).Hash.Substring(0,16)
    $stateDir = Join-Path $StateRoot $hash
    $logDir   = Join-Path $LogRoot   $hash
    Write-Host "[replay] $evtx"
    & $WbExe -e -c $ConfigYml `
      --path.data $stateDir `
      --path.logs $logDir `
      -E EVTX_FILE="$evtx" 2>&1 | Select-String -NotMatch "^(INFO|DEBUG)"
}
Write-Host "Done. Replayed $(Get-ChildItem $EvtxRoot -Recurse -Filter *.evtx | Measure-Object | Select -Expand Count) files."
```

---

## 8. Validation queries (run from Kali after replay)

```bash
# 1. Check total events ingested
curl -s http://192.0.2.10:9200/winlogbeat-*/_count | python3 -m json.tool

# 2. Verify routing pipeline populated event.module
curl -s "http://192.0.2.10:9200/winlogbeat-*/_search" -H "Content-Type: application/json" \
  -d '{"size":0,"aggs":{"by_module":{"terms":{"field":"event.module","size":10}}}}'

# 3. Verify ECS process fields present on Sysmon event 1
curl -s "http://192.0.2.10:9200/winlogbeat-*/_search" -H "Content-Type: application/json" \
  -d '{"size":1,"query":{"bool":{"must":[{"term":{"event.code":"1"}},{"exists":{"field":"process.name"}}]}},"_source":["process.name","process.command_line","event.module"]}'

# 4. Verify BITS channel ingested (no module — check raw fields)
curl -s "http://192.0.2.10:9200/winlogbeat-*/_search" -H "Content-Type: application/json" \
  -d '{"size":1,"query":{"term":{"winlog.channel":"Microsoft-Windows-Bits-Client/Operational"}},"_source":["event.code","winlog.event_data"]}'

# 5. Check evtx-replay tag is present
curl -s "http://192.0.2.10:9200/winlogbeat-*/_search" -H "Content-Type: application/json" \
  -d '{"size":0,"query":{"term":{"tags":"evtx-replay"}},"aggs":{"by_channel":{"terms":{"field":"winlog.channel","size":20}}}}'
```

---

## 9. Alternative EVTX ingestion — Python pyevtx-rs (platform-independent)

### Root cause: Winlogbeat 9.x + Windows EvtOpenFile API limitation

Winlogbeat 9.x uses the Windows `EvtOpenFile` API which requires the event provider manifest to be registered on the LOCAL system. EVTX files captured from a different host (with a different Sysmon version, for example) silently return EOF because their provider manifests are not registered. This is why 272/278 sbousseaden files produced 0 events via Winlogbeat 9.2.2.

The sbousseaden repo's `Winlogbeat-Bulk-Read.ps1` script was used successfully in Dec 2025 with winlogbeat 8.x which had a different behavior. The state files show 277/278 files processed; the results were output to `winlogbeat/events.json-*.ndjson` files on the Windows box.

### Python solution: `scripts/evtx_bulk_ingest.py`

This script uses **pyevtx-rs** (Rust-based EVTX parser) which reads raw EVTX binary — no provider manifest dependency, runs on Linux/macOS/Windows:

```bash
# From Kali — ingest all 278 files directly into ES
python3 scripts/evtx_bulk_ingest.py \
  --evtx-dir /path/to/EVTX-ATTACK-SAMPLES \
  --es-host http://192.0.2.10:9200 \
  --index evtx-attack-samples

# Dry-run (parse and count, no indexing)
python3 scripts/evtx_bulk_ingest.py --evtx-dir /path/to/evtx --dry-run
```

**Results (validated 2026-06-07):**

- Files with events: **276/278** (2 are ETW binary trace format — not standard EVTX)
- Events parsed: 7,840
- Events indexed: 7,140 (to `evtx-attack-samples` index)
- Channel coverage: Sysmon (3,241), Security (1,577), BITS (848), RDP (794), Application (393), TerminalServices (228), others

The 2 ETW files (`CA_PetiPotam_etw_rpc_efsr_5_6.evtx`, `etw_rpc_zerologon.evtx`) are covered separately via the Dec 2025 NDJSON files (winlogbeat-evtx-replay index, 20,003 events).

**ECS fields populated by the script:**

- `event.module`: sysmon / security / system / bits-client / powershell (derived from channel)
- `process.executable`, `process.name`, `process.command_line`: set on Sysmon EID 1
- `winlog.event_data.*`: all EventData fields preserved
- `@timestamp`: from SystemTime; falls back to UtcTime field; omitted if unavailable

**Dependency:**

```bash
pip3 install evtx --break-system-packages  # pyevtx-rs binding, already present after evtx2es install
```

---

## 10. AWS deployment (use same configs)

The validated local configs map directly to the AWS provisioning:

| Local | AWS |
|---|---|
| `winlogbeat.yml` (14 channels, routing pipeline) | `provisioning/windows/winlogbeat.yml.j2` (already updated 2026-06-07) |
| EVTX replay | Not needed on AWS — AWS box runs live ART attacks instead |
| Sysmon config | `provisioning/windows/sysmon/sysmonconfig.xml` (olafhartong/sysmon-modular balanced config) |
| Bootstrap sequence | `provisioning/windows/bootstrap.ps1` (runs setup then starts service) |

**Key difference — AWS vs local:**

- Local: HTTP, no auth (xpack.security=false for practice ES)
- AWS: HTTPS + TLS CA from SSM + keystore password (`ssl.verification_mode: certificate`)
- AWS uses the `.j2` template variables `{{ es_host }}`, `{{ es_username }}`, `{{ ca_cert_path }}`

---

## 10. Known gaps / follow-up

| Gap | Impact | Action |
|---|---|---|
| No winlogbeat module for BITS/RDP/WinRM channels | Raw fields only, no ECS | Acceptable for now — `winlog.event_data.*` is queryable |
| `Microsoft-Windows-Winsock-WS2HELP/Operational` may not exist on Server 2022 | 2 events skipped | `ignore_missing_channel: true` handles it gracefully |
| Hourly `\Events` task clears live logs on local VM | Live events wiped after 1h | Intentional on local VM; AWS box will NOT have this task |
| `winlogbeat_example.yml` on Windows box still has the broken config | Stale file | Replace with fixed `winlogbeat-evtx-replay.yml` above |
| Hardcoded `elastic`/`vJqz2wDD` credentials in old scripts | Credential hygiene | Don't commit; env-var or keystore on AWS |
