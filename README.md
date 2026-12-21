# CrowdSentinel Range

![CrowdSentinel Range — Reikai Security](repo_logo.png)

An ephemeral AWS lab that produces labelled attack telemetry in Elasticsearch for
**CrowdSentinel** incident-response, threat-hunting and DFIR demos, plus a separate set of
targets for CrowdSentinel posture.

## What it builds

- **The range** (`make up`): an Ubuntu 22.04 SIEM (Elasticsearch, Auditbeat, Filebeat, Sysmon for
  Linux, Velociraptor server and client) and a Windows Server 2022 target (Sysmon, Winlogbeat,
  PowerShell logging, Velociraptor client) in a private VPC reached only through SSM.
- **Attacks** (`make attack`, `make attack-windows`): kill-chains of single Atomic Red Team tests
  rendered from a pinned ART commit, plus PurpleSharp on Windows. Named-adversary profiles: APT29,
  FIN6 and APT41 on Linux; FIN7 and APT41 on Windows. Microsoft Defender is off on the target.
- **Sample data**: EVTX-ATTACK-SAMPLES (278 files, 37,364 events), optional OTRF
  Security-Datasets and your own CEF SSH file.
- **Posture network domain** (`make posture-up`): Windows and Ubuntu targets with no
  internet route. The Ubuntu 24.04 target runs locally in Docker by default.
- **Range map** (`make range-map`) and **detection coverage** (`make coverage`).

## Security model

- **The hosts are weak on purpose** so the attacks land.
- **The network is not.** The hosts have no public IP: you reach them only through SSM tunnels on
  `127.0.0.1`. Your `/32` is detected at deploy, and the deploy stops if that fails. The range has
  outbound NAT for TCP 80/443 and DNS only; the posture network domain has no internet route.
- Use a dedicated AWS account (recommended, not enforced).

## Requirements

- **Free checks:** Terraform 1.10 or later, [uv](https://docs.astral.sh/uv/), jq, tflint, trivy.
- **Live range:** an AWS account, the AWS CLI with the Session Manager plugin, python3, curl, git, jq.
- **Investigating:** Claude Code and the
  [CrowdSentinel MCP server](https://github.com/thomasxm/CrowdSentinels-AI-MCP), cloned next to this
  repository (or set `CS_REPO=/path`) with its `./setup.sh` run.
- **Local posture box:** Docker (not rootless).
- **Optional:** Hayabusa for `make coverage-evtx`; PowerShell 7 with PSScriptAnalyzer for `make ci-local`.

## Set up (once per AWS account)

```bash
git clone https://github.com/thomasxm/crowdsentinel-range-infrastructure && cd crowdsentinel-range-infrastructure
./bootstrap/operator-role/create-operator-role.sh   # the scoped IAM role the range deploys as
make state-backend                                  # encrypted, versioned S3 state bucket
make verify                                         # optional: every free check
```

The role is created for `AWS_REGION` (default `eu-west-2`): deploy in the same region.
`make destroy` removes neither. One range per AWS account. The state bucket is
`crowdsentinel-range-tfstate-<account id>` and is used only if your account owns it; if the name is
taken, set `TF_STATE_BUCKET` to a name of your own for every command.

## Use

```bash
make up                  # deploy both hosts and load the sample data; a failed deploy is destroyed
make attack              # Linux kill-chain   -> auditbeat-*, filebeat-*
make attack-windows      # Windows kill-chain -> winlogbeat-* (refuses while Defender is on)
./scripts/range-mcp.sh   # leave running: ES tunnel :19200, Velociraptor API :8001, MCP server :8000/mcp/
```

Register the server with Claude Code once:
`claude mcp add --transport http crowdsentinel http://127.0.0.1:8000/mcp/`. Then, in another Claude
Code session, run `/mcp` and ask, for example, "run a Windows threat hunt and treat it as real".
`make mcp-watch` shows every tool call live.

```bash
make destroy             # the range and the posture network domain; fails if anything billable is left
```

| Setting | Effect |
|---|---|
| `APT=<slug>` | run one adversary profile: `apt29`, `fin6`, `apt41` (Linux); `fin7`, `apt41` (Windows) |
| `DWELL=1` | with `APT` on `make attack`: spread the run over the profile's tempo |
| `MODE=cleanup` | `make attack MODE=cleanup` reverts the Linux kill-chain |
| `KEEP_RIG=1` | keep the attack tooling and its own events (removed after each run otherwise) |
| `HIDE_IP=1` | mask your public IP in the `make up` output |
| `KEEP_ON_FAIL=1` | keep a failed `make up` for debugging |
| `SEED_DATA=/path/ssh.cef` | load a CEF SSH file into `cef-ssh` during `make up` (or `make seed FILE=...` with the tunnel up) |
| `EVTX_DIR=/path` | use your own copy of the EVTX samples |
| `AWS_REGION` | region (default `eu-west-2`); elsewhere also set `TF_VAR_linux_ami_id=` (empty: latest Ubuntu 22.04) |
| `TF_STATE_BUCKET` | state bucket name (default `crowdsentinel-range-tfstate-<account id>`) |
| `RANGE_VPC_CIDR`, `POSTURE_VPC_CIDR` | address ranges (see below) |

`make help` lists every target. Optional extras:

- `make ingest-datasets`: OTRF corpora into `securitydatasets-mordor`, timestamps spread over the
  60 days before the last attack (`REBASE_WINDOW=0` keeps the originals).
- `make ir-demo-data`, then `make ir-demo-check` (needs the `claude` CLI): the IR demo in
  [docs/demo-ir-live-range.md](docs/demo-ir-live-range.md).
- Check ingestion (with the tunnel up):

  ```bash
  PW=$(./scripts/range.sh espw)
  curl -sk -u "elastic:$PW" 'https://localhost:19200/_cat/indices?v'
  ```

### What lands in Elasticsearch

| Index | From |
|---|---|
| `winlogbeat-*` | Windows target: Sysmon, Security, PowerShell and the other channels |
| `auditbeat-*` | Linux SIEM: kernel audit (curated rules) and file integrity |
| `filebeat-*` | Linux SIEM: `/var/log` and Sysmon for Linux |
| `evtx-attack-samples` | EVTX-ATTACK-SAMPLES at a pinned commit, fetched into `.cache/` by `make up`, `make attack-windows` or `make ingest-evtx` |
| `securitydatasets-mordor` | `make ingest-datasets` |
| `cef-ssh` | your CEF file (`SEED_DATA` or `make seed`) |

Velociraptor forensics are queried live through CrowdSentinel, not stored in Elasticsearch.

- **After each attack** the tooling is removed from the host, and the harness's own events (its
  scripts, PurpleSharp, the `cs-range` sentinel) are deleted from `winlogbeat-*`, `auditbeat-*` and
  `filebeat-*`; technique telemetry stays. `make attack-cleanup` runs this alone (dry run;
  `MODE=apply` deletes).
- **What the attacks change:** only pinned, individually checked ART test numbers run, never a whole
  technique. They leave persistence on purpose: on Linux a cron file, a systemd service and lines in
  root's `.bash_profile` and `.bashrc`; on Windows an HKCU Run key.

## Address ranges

The range uses `10.50.0.0/16` and the posture network domain `10.60.0.0/16`. Neither VPC is peered
or linked by VPN, so the defaults work in every account and do not clash with your own network.
Change them only if you connect a VPC to a network that uses them, on the deploy that creates it:

```bash
RANGE_VPC_CIDR=10.70.0.0/16 POSTURE_VPC_CIDR=10.80.0.0/16 make up
```

Each must be a private /16 to /20 with no host bits set, and the two must not overlap. Prefer
`10.x`: Docker on the SIEM uses 172.17–172.31 and 192.168. A VPC that is up keeps its range, and a
different setting is refused. Teardown needs no setting.

## Posture network domain

A separate stack (own VPC and state, `terraform/posture-network-domain/`): no internet route, DNS
limited to AWS names, no inbound rule, and WinRM and sshd bound to `127.0.0.1` in each guest,
reached only by SSM port forwarding.

| Target | OS | Access | Local port |
|---|---|---|---|
| `win2025` | Windows Server 2025 | PSRP, OpenSSH | 15986, 2322 |
| `win2022` | Windows Server 2022 | PSRP | 25986 |
| `dc2022` | Windows Server 2022 domain controller (`posture.internal`, lab CA) | PSRP | 35986 |
| `ubuntu2404` | Ubuntu 24.04 (local Docker box by default) | SSH: scan and patch accounts | 2324 |
| `ubuntu2204` | Ubuntu 22.04 | SSH: scan and patch accounts | 2325 |

```bash
export POSTURE_SCAN_PUBKEY=~/keys/posture-scan.pub      # required: one ssh-ed25519 public key
export POSTURE_PATCH_PUBKEY=~/keys/posture-patch.pub    # optional: adds the Linux patch account
make posture-up                                         # all targets (POSTURE_TARGETS=dc2022,... for some)
make posture-connect                                    # port forwards (make posture-disconnect stops them)
make posture-plant                                      # optional: weaknesses for posture to find and fix
make posture-status
make posture-down                                       # destroy and check nothing is left billing
```

- Pins (host keys, WinRM certificates, `known_hosts`, passwords) go to `.posture-network-domain/`.
- A backstop timer runs `posture-down` after `POSTURE_BACKSTOP_HOURS` (default 8, `0` turns it off),
  and each AWS guest powers off after the same time (8 h when the backstop is off). Still tear down
  when you are done.
- Images are stock until `make posture-plant`, except dc2022's lab CA, whose certificate templates
  are weak from the start (ESC1, ESC4, ESC15).
- Fixtures: [`linux/plant.sh`](provisioning/posture/linux/plant.sh) lists its 25 at the top (those
  needing a package mirror are skipped on AWS); [`windows/plant.ps1`](provisioning/posture/windows/plant.ps1)
  adds persistence, weak service permissions and an unquoted service path, after switching Defender
  off.

### The local Ubuntu box

`ubuntu2404` is a Docker container on your machine unless `POSTURE_LINUX=aws`: free, up in seconds,
and patchable because it reaches Ubuntu's mirrors. Same port, accounts and `known_hosts` as on AWS.

```bash
make posture-linux-up      # Docker only, no AWS; uses the same POSTURE_*_PUBKEY settings
make posture-linux-plant   # optional fixtures
make posture-linux-down
```

- Each `up` is a fresh box with a new host key: re-import `known_hosts` into posture.
- `POSTURE_LINUX=keep` leaves a running box untouched while `posture-up`, `posture-plant` and
  `posture-down` work on the AWS targets.
- It is a container, not a VM. On Docker before 28, root in the box can affect your whole machine
  (shared cgroup tree) and its SSH port is reachable from your LAN
  ([moby#41872](https://github.com/moby/moby/issues/41872)). It refuses cgroup v1, rootless Docker
  and machines with a cloud metadata service. Use `POSTURE_LINUX=aws` if that is not acceptable.

## Range map

```bash
make range-map                              # http://127.0.0.1:8765
make range-map RANGEMAP_ARGS="--no-aws"     # the local box only
```

Shows every range and posture host (up, provisioning, setup failed, late, down) and, for each plant
in [`plants.yaml`](provisioning/posture/plants.yaml), whether it is present, partial, remediated,
removed or regressed, beside what CrowdSentinel posture reports. Each host keeps one session open
(`docker exec` or SSM) with a heartbeat every 2 s; plant checks run every 60 s at the lowest priority
and wait while the host is busy. It is read-only and listens on `127.0.0.1` only. **Start it before
you plant:** a plant counts as fixed only once the map has seen it present. History is kept in
`.runs/rangemap/`.

## Detection coverage

```bash
make coverage                                           # pinned SigmaHQ rules -> winlogbeat-* -> .coverage-report/
SIGMA_TIER=all make coverage                            # wider rule set (core, core+, core++, all)
INDICES=securitydatasets-mordor make coverage           # score the OTRF corpus over its own window
make coverage-evtx                                      # offline, with Hayabusa
```

Scores the techniques detected against those run in the last attack, and writes `coverage.json` and
an ATT&CK Navigator layer. Windows only: Linux needs `SIGMA_DIR` and `PIPELINE`.

## Architecture

![CrowdSentinel range and posture network domain: two separate VPCs in one AWS region, reached
only through SSM tunnels from the operator workstation](docs/images/range-diagram.svg)

[`docs/images/generate_range_diagram.py`](docs/images/generate_range_diagram.py) draws the diagram:
change it there and re-run it (`--check` says whether the SVG is current).

The two networks, how you reach them and how everything is torn down. The address ranges are
the defaults (see [Address ranges](#address-ranges)). What runs where:

```text
┌─ AWS eu-west-2 ──────────────────────────────────────────────────────────────────────────────┐
│                                                                                              │
│ ┌─ Range VPC 10.50.0.0/16 (make up / make destroy) ────────────────────────────────────────┐ │
│ │ Public subnet: IGW + NAT gateway; egress 80 / 443 / 53 only                              │ │
│ │ Private subnet: no public IPs, IMDSv2, encrypted disks, SSM VPC endpoints                │ │
│ │                                                                                          │ │
│ │ ┌─ Linux SIEM (Ubuntu 22.04) ────────────────┐  ┌─ Windows target (Server 2022) ───────┐ │ │
│ │ │ Elasticsearch 8.15.3 (Docker, TLS)      ◄──┼──┼── Winlogbeat 8.15.3 (14 channels)    │ │ │
│ │ │ Auditbeat + Filebeat (kernel audit, logs)  │  │   Sysmon64 (sysmon-modular)          │ │ │
│ │ │ Sysmon for Linux 1.5.2                     │  │   Microsoft Defender off             │ │ │
│ │ │ Velociraptor server + Linux client      ◄──┼──┼── Velociraptor client                │ │ │
│ │ │ pyhuman (benign user activity)             │  │   ART + PurpleSharp (per attack)     │ │ │
│ │ │ ART (Linux kill chains)                    │  │                                      │ │ │
│ │ └────────────────────────────────────────────┘  └──────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────────────────────────────────┘ │
│    the two VPCs are not connected (no peering, no transit)                                   │
│ ┌─ Posture network domain VPC 10.60.0.0/16 (make posture-up / make posture-down) ──────────┐ │
│ │ No internet route · SSM VPC endpoints · DNS Firewall (AWS names only)                    │ │
│ │ win2025 (PSRP + SSH) · win2022 (PSRP) · dc2022 (domain controller, lab CA)               │ │
│ │ ubuntu2204 (SSH) · ubuntu2404 too with POSTURE_LINUX=aws                                 │ │
│ │ WinRM and sshd on 127.0.0.1 in each guest                                                │ │
│ └──────────────────────────────────────────────────────────────────────────────────────────┘ │
└─────────────┬───────────────────────────────────────────────┬────────────────────────────────┘
              │ SSM tunnels                                   │ SSM port forwards
              │ :19200 Elasticsearch                          │ PSRP 15986 / 25986 / 35986
              │ :8001 Velociraptor API                        │ SSH 2322 / 2324-2325
┌─────────────▼───────────────────────────────────────────────▼────────────────────────────────┐
│ Operator machine                                                                             │
│                                                                                              │
│ CrowdSentinel IR MCP server   ./scripts/range-mcp.sh · up to 149 tools (25 Velociraptor)     │
│ CrowdSentinel posture         CLI + MCP server · up to 79 tools                              │
│ ubuntu2404 posture box        Docker, the default (SSH on 127.0.0.1:2324)                    │
│ Range map                     make range-map → http://127.0.0.1:8765                         │
│ Tool calls, live              make mcp-watch                                                 │
│                                                                                              │
│ Claude Code ── MCP ──► both servers: natural-language threat hunting and posture             │
└──────────────────────────────────────────────────────────────────────────────────────────────┘
```

**Data flows:**

- `kernel audit (curated rules) and file integrity → Auditbeat → ES` (Linux, ECS)
- `/var/log and Sysmon for Linux → Filebeat → ES`
- `Sysmon, Security, PowerShell and other channels → Winlogbeat → ES` (14 channels)
- `evtx-attack-samples` (278 files, 37,364 events, fetched at a pinned commit)
- `Velociraptor agents → VR server → :8001 SSM tunnel → CrowdSentinel MCP` (live host forensics)
- `ES ← :19200 SSM tunnel ← CrowdSentinel MCP ← Claude Code`
- `posture targets → SSM port forwards (PSRP, SSH) → CrowdSentinel posture` (the local box: 127.0.0.1:2324)

## Open-source components

| Component | Used for |
|---|---|
| [Terraform](https://github.com/hashicorp/terraform) | VPCs, EC2, IAM, SSM parameters |
| [Elasticsearch and Beats](https://github.com/elastic) 8.15.3 | SIEM store (Docker, TLS); Winlogbeat, Auditbeat, Filebeat |
| [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) with [sysmon-modular](https://github.com/olafhartong/sysmon-modular), [Sysmon for Linux](https://github.com/microsoft/SysmonForLinux) | process, network and registry telemetry |
| [Velociraptor](https://github.com/Velocidex/velociraptor) 0.76.6 | live endpoint forensics |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | attack tests, rendered from a pinned commit |
| [PurpleSharp](https://github.com/mvelazc0/PurpleSharp) | extra Windows discovery telemetry |
| [CTID Adversary Emulation Library](https://github.com/center-for-threat-informed-defense/adversary_emulation_library) | named-adversary profiles (`scenarios/apt/`) |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), [Security-Datasets](https://github.com/OTRF/Security-Datasets) | sample data |
| [pyevtx-rs](https://github.com/omerbenamram/pyevtx-rs) | EVTX parsing |
| [pySigma](https://github.com/SigmaHQ/pySigma), [Hayabusa](https://github.com/Yamato-Security/hayabusa) | detection coverage |
| [MITRE human](https://github.com/mitre/human) | benign activity (vendored, not started by default) |
| [CrowdSentinel MCP](https://github.com/thomasxm/CrowdSentinels-AI-MCP) | hunting, IR and Velociraptor tools for Claude Code |
| tflint, trivy, checkov, KICS, detect-secrets, gitleaks, [prek](https://github.com/j178/prek) | checks and hooks |

## Layout

```text
bootstrap/     one-time per account: operator IAM role, S3 state bucket
terraform/     the range (modules, mocked tests); posture-network-domain/ is the second stack
provisioning/  host set-up: linux/, windows/, posture/ (targets, plants, probes), rangemap/, seed/
scenarios/     ATT&CK scenarios and schema; apt/ adversary profiles; ir-demo/
range_tools/   scenario and Beats rendering, coverage scoring, range map
scripts/       range.sh (behind the AWS targets), range-mcp.sh, posture, ingest, coverage, scrub
tests/         unit/ (free), integration/ (Testcontainers, live-range E2E), uat/
docs/          guides; plans/ holds design notes
```

Local working folders (gitignored): `.cache/` EVTX samples, `.runs/` attack manifests and range-map
history, `.vr/` Velociraptor API client, `.posture-network-domain/` pins, `.sigma/` rules,
`.coverage-report/` results.

## Development

```bash
make verify                              # free: terraform fmt/validate/test, tflint, trivy, checkov, unit tests, detect-secrets
make ci-local                            # the CI jobs switched off by CI_LONG_JOBS (Docker, PowerShell 7)
uv tool install prek && prek install     # hooks: detect-secrets, gitleaks, ruff, ShellCheck and more
```

CI ([`pr.yml`](.github/workflows/pr.yml)) runs on every pull request and push to `main`: tflint,
gitleaks, detect-secrets and KICS always; Terraform tests, the IaC scan, Python tests and
PSScriptAnalyzer only while the repository variable `CI_LONG_JOBS` is not `off`.
[`integration.yml`](.github/workflows/integration.yml) is a manual, gated live-range test. If your git
sets a global `core.hooksPath`, run `git config core.hooksPath .git/hooks` before `prek install`.
After adding a flagged but safe string, regenerate the baseline with `make secrets-baseline`, then
mark it with `uvx --from detect-secrets==1.5.0 detect-secrets audit .secrets.baseline`.

## Documentation

- [docs/CYBER_RANGE.md](docs/CYBER_RANGE.md): overview
- [docs/demo-ir-live-range.md](docs/demo-ir-live-range.md): the IR demo
- [docs/codebase-structure-and-design-patterns.md](docs/codebase-structure-and-design-patterns.md): code guide
- [bootstrap/state-backend/README.md](bootstrap/state-backend/README.md), [tests/integration/README.md](tests/integration/README.md)
- [docs/plans/](docs/plans/): design notes
