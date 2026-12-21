# Add Velociraptor server + agents to the range (2026-06-11)

Branch: `feat/velociraptor-server-agents`.
Goal: deploy a Velociraptor **server** on the Linux SIEM box and **clients** on BOTH the
Linux box and the Windows box, so the CrowdSentinel MCP's Phase 2 endpoint-forensics tools
(velociraptor_*) and the bidirectional pivot loop (Phases 3-4) can be live-validated.

## Topology
- **VR server** on the Linux SIEM host (systemd service). Ports:
  - Frontend `8000/tcp` — clients connect here (intra-VPC only).
  - GUI `8889/tcp` — admin UI (SSM tunnel only; not exposed).
  - API `8001/tcp` — gRPC mutual-TLS the MCP uses (SSM tunnel only; not exposed).
- **VR Linux client** on the SIEM host (collect from the box itself).
- **VR Windows client** on the Windows host (primary forensic target).
- Operator/MCP reaches the API via an **SSM port-forward on 8001** (mirrors the ES 9200 tunnel),
  pointing `VELOCIRAPTOR_API_CONFIG` at the fetched `api_client.yaml`.

## How it slots into the existing provisioning (verified)
Provisioning = S3 bundle (`provisioning/`) → SSM RunCommand → `linux/install.sh` /
`windows/bootstrap.ps1`. Secrets cross hosts via SSM Parameter Store (`extract_ca()`
publishes the ES CA to `/crowdsentinel-range/es_ca`; Windows reads it). VR reuses this exactly.

### 1. `provisioning/linux/install.sh` — new `setup_velociraptor()` stage
After `setup_and_start`, before `verify_killchain`:
- Download pinned VR binary (`VELOCIRAPTOR_VERSION`, default e.g. 0.74.x) from GitHub releases
  to `/usr/local/bin/velociraptor` (verify sha256).
- `velociraptor config generate > /etc/velociraptor/server.config.yaml`, then patch:
  - `Frontend.hostname` / `Client.server_urls` → `https://<SIEM_PRIVATE_IP>:8000/`
    (private IP from IMDS: `curl http://169.254.169.254/.../local-ipv4`).
  - `Frontend.bind_address: 0.0.0.0`; `GUI.bind_address: 127.0.0.1`; `API.bind_address: 0.0.0.0`.
  - `autocert_domain` disabled (self-signed; this is a lab).
- systemd `velociraptor-server.service` (`ExecStart=velociraptor --config server.config.yaml frontend -v`).
- `velociraptor --config server.config.yaml config client > /etc/velociraptor/client.config.yaml`.
- `velociraptor --config server.config.yaml config api_client --name mcp --role administrator
   > /etc/velociraptor/api_client.yaml` (then set `api_connection_string` so it works over the
  SSM tunnel — likely `127.0.0.1:8001` + the existing client's `ssl_target_name_override`;
  CONFIRM on the live box — this is the fiddly cert/hostname bit).
- systemd `velociraptor-client.service` (Linux client, `--config client.config.yaml client -v`).
- **Publish to SSM** (mirror extract_ca):
  - `/crowdsentinel-range/vr_client_config` (String) — the client config, read by Windows.
  - `/crowdsentinel-range/vr_api_config` (SecureString) — api_client.yaml, fetched by operator.

### 2. `provisioning/windows/bootstrap.ps1` — VR client install
- Read `/crowdsentinel-range/vr_client_config` from SSM (Get-SSMParameter / SSM API).
- Download pinned VR Windows binary (Read-S3Object from the artifact bucket, or GitHub).
- Write `C:\Program Files\Velociraptor\client.config.yaml`; install service:
  `velociraptor.exe --config client.config.yaml service install`. Start it.

### 3. Terraform
- `modules/iam/main.tf`: widen the `ssm:PutParameter` statement (currently es_ca-only) to also
  allow `/crowdsentinel-range/vr_client_config` and `/crowdsentinel-range/vr_api_config`.
  GetParameter already covers `/crowdsentinel-range/*` (Windows read path OK).
- `modules/network/main.tf`: add an **intra-VPC ingress rule** on the host SG for `8000/tcp`
  (clients → server frontend), referencing the VPC CIDR (mirror the existing 9200 intra rule
  at main.tf:137). Do NOT expose 8000/8001/8889 to operator_cidr or 0.0.0.0/0.
- `variables.tf`: `velociraptor_version` (pinned) + optional `enable_velociraptor` (default true).

### 4. `scripts/range.sh` glue
- `cmd_provision` already runs install.sh — VR provisions as part of it (gated on enable flag).
- New `cmd_vr_config` (`make vr-config`): fetch `/crowdsentinel-range/vr_api_config` from SSM →
  write `./.vr/api_client.yaml` (gitignored); print the export line.
- New `cmd_vr_connect` (`make vr-connect`): SSM port-forward `localhost:8001 → SIEM:8001`
  (mirror cmd_connect). Then operator sets `VELOCIRAPTOR_API_CONFIG=./.vr/api_client.yaml` and
  the MCP's VelociraptorTools connect over the tunnel.
- `make help`/Makefile: add `vr-config`, `vr-connect`.

## Honest risks / iteration points
- **Cert/hostname/bind for API-over-tunnel is the hard part.** Velociraptor's generated certs
  have a fixed CN; reaching the API as `127.0.0.1:8001` via SSM tunnel needs the client's
  `ssl_target_name_override` (our VelociraptorClient supports it). Expect 1-2 deploy-iterate
  cycles to nail the exact api_client.yaml `api_connection_string` + override.
- VR server + 2 clients + ES + Beats + Sysmon on a **t3.medium** — watch memory (the human
  generator is already disabled for this reason). VR server is light (~100-200MB); should fit.
  If memory-pressured, bump only the SIEM box to t3.large for VR-enabled runs.
- Binary integrity: pin version + verify sha256 (supply-chain).

## Verification
- Free: `make verify` (fmt/validate/tflint/iac-scan/py-test) — must stay green.
- Live (the comprehensive run, after this lands): `make up` → VR server+clients healthy →
  `make vr-connect` + `make vr-config` → from the MCP repo, point VELOCIRAPTOR_API_CONFIG at the
  fetched api_client.yaml → run Phase 2 tools (velociraptor_client_info, autoruns, prefetch →
  build_unified_timeline) against the live Windows client + validate VR_TIMESTAMP_FIELDS columns;
  run `make attack-windows` first for activity. Then Phase 1 live + `make destroy` (zero billing).

---
## STATUS 2026-06-11 — implemented + de-risked (free verification green)

Verified the VR config flow against the **real binary v0.76.6** locally before writing
install.sh, which collapsed the "fiddly cert" risk:
- `config generate` defaults: Frontend binds 0.0.0.0:8000; **API 127.0.0.1:8001, GUI
  127.0.0.1:8889** (loopback — reachable via SSM port-forward, NOT network-exposed). So
  no bind patching needed beyond pointing clients at the private IP.
- Only patch = `Client.server_urls: https://localhost:8000/ -> https://<private_ip>:8000/`
  (a one-line sed); `config client` then inherits it. Frontend.hostname does NOT drive
  client URLs — confirmed empirically.
- `config api_client --name mcp --role administrator <out>` writes `api_connection_string:
  127.0.0.1:8001` — **exactly** what the SSM tunnel provides. Our MCP `VelociraptorClient`
  reads ca_certificate/client_cert/client_private_key/api_connection_string with
  ssl_target_name_override="VelociraptorServer" (the VR API cert CN) — so the generated
  api_client.yaml is **directly consumable over the tunnel, zero patching**.

Implemented: install.sh `setup_velociraptor()` (binary + server/client/api configs + 2
systemd services + SSM publish); bootstrap.ps1 VR-client section (SSM read + service
install); IAM PutParameter widened to vr_client_config/vr_api_config (still name-scoped);
network intra-SG ingress 8000; range.sh `vr-config`/`vr-connect` + Makefile + .vr/ gitignore.
Decision: VR version pinned in install.sh/bootstrap.ps1 (NOT terraform vars) — consistent
with BEAT_VERSION/SYSMON_VERSION.

Free gates: terraform validate + fmt + 9/9 tftest + tflint + shellcheck + detect-secrets +
16/16 pytest — all green. NEXT: live deploy (the comprehensive run) — bring the range up,
confirm VR server+clients healthy, `make vr-config && make vr-connect`, point the MCP's
VELOCIRAPTOR_API_CONFIG at ./.vr/api_client.yaml, run Phase 2 tools against the live Windows
client + validate VR_TIMESTAMP_FIELDS columns, then Phase 1 live, then destroy.

---
## LIVE RESULTS 2026-06-11 — comprehensive run (Linux t3.large + Windows t3.medium)

End-to-end VALIDATED on a live deploy, then torn down (zero billing confirmed):
- VR server + BOTH clients enrolled: Linux C.9fc066a5… (ip-10-50-1-205) + Windows
  C.acd6e12f… (EC2AMAZ-N9G6S3G). Server/client systemd services active.
- api_client.yaml consumed by the MCP `VelociraptorClient` over the 8001 SSM tunnel,
  **zero patching** — exactly as the local-binary dry run predicted.
- New artefact tools returned real data from the live Windows client: Autoruns 1230
  rows, Lnk 2, Evtx 21,686, SRUM 0 (no data on a fresh box; tool executes correctly).
- **All 6 VR_TIMESTAMP_FIELDS columns validated** — Services.Created (50 real rows) +
  AppCompatCache.ModificationTime (1000 rows) confirmed with populated values; Prefetch
  LastRunTimes, TaskScheduler Mtime, UserAssist LastExecution, RecentDocs LastWriteTime
  confirmed as the correct EMITTED columns via the live artefact definitions (those 4
  artefacts had 0 rows on the fresh box, so column names are authoritative-by-definition,
  not yet seen populated). No MCP code changes needed.
- extract_timeline_events_from_velociraptor + detect_vr_artefact validated on the real
  captured Services rows → 50 TimelineEvents, mitre_technique T1543.003, source velociraptor.

### Bugs found + fixed (commit 8a88d0e)
1. SecureString PutParameter from the instance fails (no kms:Encrypt) → publish String.
2. api_client.yaml (~4.3KB) > SSM Standard-tier 4096-char limit → not a param;
   `make vr-config` fetches it via SSM RunCommand. client.config.yaml (~2.6KB) stays a param.

### Operational lesson — teardown
`nohup make destroy` launched from the agent harness can have its process reaped, freezing
the log mid-destroy and leaving the S3 `.tflock` orphaned. If destroy stalls: confirm no
terraform process, `terraform force-unlock -force <ID-from-.tflock>`, then re-run
`make destroy` FOREGROUND. Always verify teardown via REAL AWS state (describe-instances /
nat-gateways / vpcs), never a log string (stale logs lie).
