# Codebase Structure and Design Patterns

Date: 2026-06-07

This document analyses the `crowdsentinel-range` repository as it stands in this
working tree. It is written as a maintainer-oriented guide: what the project is,
how the code is organised, which design patterns are repeated, and where the main
engineering risks sit.

## Executive Summary

`crowdsentinel-range` is a reproducible AWS cyber-range that generates labelled
telemetry for CrowdSentinel demonstrations, threat hunting, DFIR exercises, and
end-to-end detection tests. The project is intentionally small in surface area,
but it spans several layers:

- Terraform builds the AWS range.
- Bash and PowerShell provision the Linux and Windows hosts through SSM.
- Python validates scenario manifests, renders Beats templates, and ingests CEF
  seed data.
- Jinja templates define Beat configurations.
- GitHub Actions, pre-commit hooks, Terraform tests, and pytest provide the
  local and CI quality gates.

The most important architectural idea is the separation between vulnerable host
behaviour and controlled infrastructure behaviour. The hosts are allowed to be
attackable because the range exists to produce realistic telemetry. The network,
IAM, secrets, cloud lifecycle, and operator access model are kept constrained so
that the vulnerable hosts remain inside an ephemeral lab boundary.

## Repository Shape

The repository is organised around deployment stages rather than around a single
application runtime.

| Path | Responsibility |
|---|---|
| `terraform/` | Root Terraform composition, reusable modules, variables, outputs, provider pins, and mocked contract tests. |
| `terraform/modules/network/` | VPC, subnets, route tables, NAT, SSM/S3 endpoints, security groups, NACLs, and flow logs. |
| `terraform/modules/artifacts/` | S3 artefact bucket used to distribute provisioning bundles into the range. |
| `terraform/modules/iam/` | EC2 instance role and instance profile, scoped S3/SSM/log permissions, and documented unavoidable SSM wildcards. |
| `terraform/modules/ec2_host/` | Reusable EC2 host module for both Linux SIEM and optional Windows victim instances. |
| `terraform/modules/provisioning/` | Generated ES password in SSM and S3 upload of provisioning files. |
| `terraform/posture-network-domain/` | Second composition root (own state key): the posture network domain, Windows and Ubuntu targets for CrowdSentinel posture testing (`var.targets`, `POSTURE_TARGETS`). Reuses `ec2_host`; see `docs/plans/2026-11-14-posture-network-domain-design.md`. |
| `terraform/modules/network_domain_vpc/` | Network domain VPC with no internet route (no IGW/NAT/EIP, `route = []`), no host ingress, VPC-only NACL, SSM endpoints, flow logs. |
| `terraform/modules/network_domain_iam/` | Network domain instance profile: SSM control channel + reads under `/crowdsentinel-range/posture-network-domain/*` only. |
| `provisioning/posture/windows/` | Network domain Windows bootstrap: non-admin scan account, WinRM HTTPS and sshd on 127.0.0.1, run via SSM Run Command. |
| `provisioning/posture/linux/` | Network domain Ubuntu bootstrap (bash): scan and optional patch accounts, sshd on 127.0.0.1, metadata blocked by nftables, automatic updates off. |
| `provisioning/linux/` | Linux SIEM bootstrap, Elasticsearch compose files, Auditbeat/Filebeat templates, auditd rules, and Linux attack chain. |
| `provisioning/windows/` | Windows bootstrap, Winlogbeat template, Sysmon configuration, and Windows attack tooling. |
| `range_tools/` | Small Python helper package for rendering Beat templates and validating scenario manifests. |
| `scenarios/` | Detection scenario manifests and the JSON schema that constrains them. |
| `tests/unit/` | Fast, free tests for template assumptions, manifest validation, and Windows provisioning expectations. |
| `tests/integration/` | Gated AWS end-to-end test that triggers a known scenario and asserts CrowdSentinel can find it. |
| `tests/uat/` | Operator-facing live acceptance script for an already deployed range. |
| `.github/workflows/` | Free PR pipeline and manually gated AWS integration pipeline. |
| `Makefile` | Operator entry points and local verification commands. |
| `scripts/range.sh` | Main local operator wrapper for deploy, provision, connect, seed, attack, MCP, and destroy workflows. |
| `scripts/posture_network_domain.sh` | Posture network domain commands (`posture-up/-pin/-connect/-down`, backstop timer, network domain cost check), sourced by `range.sh`. |

This structure keeps cloud composition, host configuration, validation helpers,
and runtime operator commands separate. That makes the repo easier to reason
about than a monolithic script while still keeping the project small enough to
operate from the command line.

## Primary Data Flow

The intended operational path is:

1. The operator runs `make up` or `./scripts/range.sh up`.
2. Terraform creates the VPC, subnets, endpoints, security controls, S3 artefact
   bucket, SSM parameter, IAM instance profile, and EC2 host resources.
3. Provisioning files under `provisioning/` are uploaded to S3 by the Terraform
   provisioning module.
4. The operator wrapper waits for SSM registration and dispatches Run Command.
5. The Linux host pulls the bundle from S3 and runs `provisioning/linux/install.sh`.
6. Elasticsearch starts locally on the Linux host, the ES CA is exported, Auditbeat
   and Filebeat are configured, and telemetry begins landing in ES.
7. Optional Windows provisioning installs Sysmon, enables PowerShell and audit
   logging, renders Winlogbeat, runs Beat setup, and starts shipping Windows
   telemetry to the Linux-hosted ES.
8. The operator opens an SSM tunnel from `localhost:9200` to the range ES.
9. CrowdSentinel is pointed at the tunnel and hunts the generated or seeded data.
10. `make destroy` tears the range down.

The integration workflow follows the same basic shape, but it is gated through
GitHub Actions environment approval, typed confirmation, OIDC, remote state, and
an `always()` destroy step.

## Infrastructure Design

### Root Composition

`terraform/main.tf` is a clear composition root. It wires together five module
families:

- `network`
- `artifacts`
- `iam`
- `provisioning`
- `ec2_host` for Linux and optionally Windows

The root module owns provider configuration, optional role assumption, AMI lookup
and pinning, the dedicated account check, and host instantiation. The child
modules own resource details.

This is a conventional Terraform composition pattern: keep orchestration and
cross-module wiring at the root, and keep focused resource groups in modules.
That pattern is followed consistently here.

### Network Boundary

The network module is the largest Terraform module because it encodes the range
boundary:

- Dedicated VPC and subnets.
- Private EC2 placement with no public IPs.
- SSM interface endpoints for private management.
- S3 gateway endpoint for artefact pulls.
- NAT for provisioning downloads, constrained at security group and NACL layers
  to HTTP, HTTPS, and DNS.
- Operator-only ingress to Elasticsearch on port 9200.
- Intra-range Elasticsearch access for hosts sharing the operator security group.
- Locked default security group.
- VPC flow logs.
- NACL rules as a coarse second layer.

The main design intent is not "harden the victim hosts". It is "constrain the
range boundary". That distinction appears throughout the repo and should be
preserved.

### IAM and Secrets

The IAM module avoids the broad AWS-managed SSM policy and builds a smaller
inline policy:

- SSM control channel actions use `Resource: "*"` because AWS does not provide
  useful resource-level scoping for those actions.
- S3 access is scoped to the artefact bucket.
- SSM parameter reads are scoped to `/crowdsentinel-range/*`.
- The SIEM host can publish only the ES CA parameter, not overwrite the ES
  password.
- CloudWatch Logs permissions are scoped to the range log group pattern.

The provisioning module generates the Elasticsearch password and stores it as an
SSM SecureString. Beat configurations refer to `${ES_PASSWORD}` and the host
installers put the password into Beat keystores. That keeps secrets out of the
rendered YAML files.

### Artefact Distribution

Provisioning is distributed as an S3 bundle rather than embedding every step in
user data. Terraform uploads all files under `provisioning/`, excluding transient
Python bytecode. The root module also explicitly depends on the artefact bucket
configuration before uploading the bundle, which avoids race conditions between
bucket setup and S3 object read-back.

This is a useful pattern for this project because provisioning scripts are large,
iterated frequently, and need to be testable outside Terraform.

## Operator Workflow Design

`scripts/range.sh` is the main local workflow controller. It wraps Terraform, AWS
CLI, SSM, Elasticsearch seed ingestion, CrowdSentinel MCP startup, attack
execution, and teardown.

Key patterns in this script:

- `set -euo pipefail` for strict shell execution.
- Small shell functions for each operator command.
- Fail-closed operator IP detection.
- SSM online polling before Run Command.
- JSON encoding of SSM command parameters to avoid brittle shell escaping.
- A deploy failure trap that destroys partial resources unless `KEEP_ON_FAIL=1`.
- Best-effort seed ingestion that does not fail an otherwise successful deploy.
- Tunnel lifecycle handling for temporary auto-seed sessions.
- Clear split between local orchestration and in-guest execution.

The script is pragmatic rather than abstract. That is suitable here: it is an
operator entrypoint, not a reusable library. The important thing is that it keeps
dangerous behaviour explicit, especially deployment, attack execution, and
destroy.

## Provisioning Design

### Linux Provisioning

`provisioning/linux/install.sh` bootstraps the Linux SIEM host. It installs Docker,
starts single-node Elasticsearch, extracts and publishes the ES CA, installs
Auditbeat and Filebeat, installs Sysmon for Linux, renders Beat configs, runs Beat
setup, and starts telemetry collectors.

The implementation repeats several good patterns:

- Idempotent checks before installation where possible.
- Pinned component versions for reproducibility.
- Explicit apt IPv4 configuration because the range does not have IPv6 egress.
- Host-side rendering using simple placeholder substitution, while CI uses the
  same templates through Jinja rendering in Python.
- Beat keystore usage for ES passwords.
- Service state verification after starting Beats.
- Best-effort behaviour only for non-critical noise generation.

The Linux bootstrap treats Auditbeat as the primary ECS source. Filebeat provides
syslog/auth and additional log sources. Sysmon for Linux is present, but the code
comments are clear that it is not the primary ECS-normalised Linux detection
source.

### Windows Provisioning

`provisioning/windows/bootstrap.ps1` configures Windows telemetry. It fetches the
ES password and CA from SSM, installs Sysmon, enables PowerShell logging, configures
audit policy, installs Winlogbeat, renders `winlogbeat.yml`, creates the Beat
keystore, runs Winlogbeat setup, and starts the service.

Important patterns:

- `$ErrorActionPreference = 'Stop'` to avoid silent PowerShell failures.
- SSM is the source of credentials and CA material.
- PowerShell script-block logging, module logging, transcription, and command-line
  process auditing are explicitly enabled.
- Winlogbeat modules are used, not just raw event channel forwarding.
- Beat setup runs before normal shipping, which is necessary for templates and
  ingest pipelines.

The Windows path is present and tested, but the local `make up` command currently
passes `enable_windows=false`, so local operator flow and full integration flow
are at different maturity levels.

## Telemetry and Detection Model

The repository is designed around ECS-compatible telemetry that CrowdSentinel can
hunt directly.

For Windows, the critical requirement is the use of Winlogbeat modules:

- `powershell`
- `sysmon`
- `security`

Those modules populate fields such as `powershell.file.script_block_text`, which
the E2E test and CrowdSentinel rules depend on. Raw channel forwarding would not
be enough.

For Linux:

- Auditbeat owns the audit netlink and loads curated audit rules.
- Filebeat ships system logs and extra log files.
- Sysmon for Linux events are routed to a dedicated log file and shipped as an
  additional source.

For seeded datasets:

- `provisioning/seed/ingest_cef.py` parses CEF logs.
- It creates keyword mappings for fields CrowdSentinel aggregates.
- It bulk indexes into a configurable ES index, defaulting to `cef-ssh`.

For deterministic detection:

- `scenarios/t1059-encoded-powershell.yml` defines a sentinel-bearing encoded
  PowerShell scenario.
- `tests/integration/test_e2e_detection.py` triggers the scenario through SSM,
  waits for the sentinel in ES, opens an SSM tunnel, and asserts CrowdSentinel can
  hunt the result and map it to `T1059.001`.

This is a strong pattern: the repo does not merely check that services are
running. It checks that telemetry lands and can be consumed by the downstream
tool it exists to feed.

## Attack Generation Design

There are two attack-generation paths.

The Linux path uses a curated Atomic Red Team-derived kill chain:

- `generate-killchain.py` fetches pinned Atomic Red Team YAML from a specific
  commit.
- It selects explicit technique/test numbers.
- It applies overrides to keep commands bounded to safe locations.
- It deny-checks destructive command patterns.
- It emits a self-contained `killchain.generated.sh`.
- `run-killchain.sh` sources the generated file and runs or cleans up the staged
  commands with timeouts.

The Windows path uses `attack-tools.ps1`:

- It installs Invoke-Atomic.
- It optionally downloads PurpleSharp.
- It defines `Invoke-RangeScenario`, which emits a sentinel-bearing encoded
  PowerShell command for deterministic E2E testing.

The repeated pattern is curated execution. The repo avoids "run a whole technique"
style execution and instead selects specific tests or scenario functions. That is
important because Atomic Red Team contains destructive examples.

## Python Helper Design

The Python package is intentionally small:

- `range_tools/beats.py` renders the Beat Jinja templates with `StrictUndefined`.
- `range_tools/scenarios.py` validates scenario YAML against `scenarios/schema.json`.

The helper code is almost pure logic, which keeps the unit tests fast and cheap.
There is little framework overhead. The repo uses Python where it needs structured
parsing, template rendering, or HTTP/JSON logic, not as a general orchestration
layer.

`provisioning/seed/ingest_cef.py` is a standalone script rather than part of
`range_tools`. That is reasonable because it is an operator/provisioning utility
with environment-driven Elasticsearch connection details.

## Test and Verification Design

The repo uses a layered verification model.

### Pre-Commit

The pre-commit configuration covers:

- Secret scanning.
- Generic syntax and hygiene checks.
- Markdown linting.
- Makefile linting.
- Jinja template linting.
- Ruff for Python.
- Terraform formatting.
- ShellCheck.
- GitHub Actions linting.
- YAML linting.
- Gitleaks.
- Pre-push/manual Terraform validation, tflint, Trivy config, Checkov, and
  PSScriptAnalyzer.
- Meta checks for hook applicability.

The global exclude preserves vendored `pyhuman` code, which is the right boundary
for pinned third-party source.

### Unit Tests

The unit tests assert the assumptions most likely to break the demo:

- Winlogbeat modules are enabled.
- Winlogbeat points to ES and collects Sysmon/PowerShell channels.
- Auditbeat and Filebeat render expected modules and TLS settings.
- Scenario manifests conform to the schema.
- ES|QL detection types are rejected for automated E2E expectations.
- Windows provisioning contains the expected logging and Beat setup behaviours.

These tests are not broad, but they are well targeted. They protect the project
from configuration regressions that would otherwise only be discovered after an
expensive AWS deploy.

### Terraform Contract Tests

The Terraform tests use mocked providers to assert plan-time properties:

- Hosts require IMDSv2.
- Host root volumes are encrypted.
- Hosts have no public IPs.
- SSM VPC endpoints exist.
- Flow logs exist.
- S3 public access blocks are enabled.
- ES password is a SecureString.
- The provisioning bundle is uploaded.
- Operator ingress is locked to `operator_cidr`.
- Empty or world-open operator CIDRs fail validation.

This is a strong pattern for free CI: it moves security and lifecycle claims into
tests without spending AWS money.

### Integration and UAT

The integration workflow is manual and gated. It uses typed confirmation,
environment approval, OIDC credentials, remote backend configuration, real
Terraform apply, host provisioning, E2E tests, and automatic destroy.

The UAT script is operator-facing. It assumes the range is already up, opens an
SSM tunnel, plants CEF data, hunts planted data, hunts live Auditbeat data, and
documents pending Windows acceptance checks.

## Design Patterns Used Repeatedly

### Ephemeral Infrastructure

The project assumes the range should be created, used, and destroyed. Persistent
cloud artefacts are discouraged. `scripts/range.sh` includes failure cleanup, and
the integration workflow destroys in an `always()` step unless explicitly told to
keep the range alive.

### Fail-Closed Inputs

The operator CIDR has no Terraform default and rejects empty or world-open values.
The operator wrapper refuses to deploy when IP detection fails. This prevents a
common cyber-range failure mode: falling back to `0.0.0.0/0`.

### Boundary-First Security

The repo accepts intentionally weak hosts but tightens the boundary around them.
Controls live in VPC design, SSM-only management, no public EC2 IPs, IAM scoping,
secret handling, S3 public access blocking, and flow logs.

### SSM Instead of SSH/RDP

Both local and CI workflows use SSM Run Command and SSM port forwarding. This
keeps inbound management ports out of the design and gives a consistent path for
Linux and Windows provisioning.

### Artefact Bundle Provisioning

Terraform creates infrastructure and uploads the bundle. Host scripts perform
installation. This avoids stuffing large installer logic into Terraform, while
still keeping host code versioned and deployable.

### Schema-First Scenarios

Scenario manifests are constrained by JSON Schema and unit tests before they ever
drive a live range. This keeps detection expectations explicit.

### Template-Backed Telemetry Configuration

Beat configs are Jinja templates in the repo. They are rendered by Python tests
and by host-side provisioning with equivalent substitutions. The design keeps the
same source templates close to the host bootstrap scripts.

### Deterministic Sentinels

The E2E Windows scenario uses a unique sentinel string. This avoids vague tests
such as "some PowerShell event exists" and makes the integration assertion tied
to a specific generated event.

### Curated Attack Execution

The Linux attack chain is generated from pinned ART inputs, specific test
numbers, overrides, and deny checks. The Windows E2E path triggers a specific
scenario function. This is safer and more auditable than running broad technique
families.

### Tiered Cost Model

The repo separates free checks from paid AWS checks. PR CI uses formatting,
linting, mocked Terraform tests, secret scans, and unit tests. Real AWS is
manual, gated, and destroyed automatically.

## Design Trade-Offs

### Bash as the Operator Layer

Using Bash for `scripts/range.sh` keeps the operator workflow simple and close to
the commands an engineer would run manually. The trade-off is shell quoting and
error-handling complexity, especially around SSM commands. The script mitigates
this by JSON-encoding command parameters and keeping commands in named functions.

### Host Bootstrap Instead of Golden Images

The repo installs dependencies at deploy time. That keeps the range reproducible
from source and avoids persistent AMIs, but it increases deploy time and requires
NAT egress for package/tool downloads. The code compensates with version pins,
local container validation guidance, and explicit egress constraints.

### Single Linux Host as SIEM and Victim

The Linux EC2 instance runs Elasticsearch and host telemetry tooling. This reduces
cost and simplifies the first vertical slice, but it creates resource pressure and
means host activity can include Elasticsearch/Docker noise. The Beat templates
therefore include targeted noise suppression.

### Modules Over Deep Abstraction

Terraform modules are focused but not over-factored. The `ec2_host` module is
generic; network and IAM modules are domain-specific. This balance is appropriate:
the range has few repeated resource shapes, and over-abstraction would obscure
the security model.

## Areas to Watch

### Documentation Drift Around Egress

The README describes strict operator-only networking and egress containment. The
current network module includes NAT and world-destination egress for HTTP, HTTPS,
and DNS so provisioning can download packages and tools. That may be the right
trade-off, but the wording should stay precise: ingress is operator-only, while
egress is port-restricted rather than absent.

### Terraform Egress Contract Surface

`terraform/outputs.tf` exposes `operator_egress_cidr` as the intra-VPC egress
rule. The network module now also defines HTTP, HTTPS, and DNS egress to
`0.0.0.0/0`. If the project wants contract tests to cover the full egress story,
the output/test surface should expose all egress rules or a derived list of
permitted world egress ports.

### Local Flow Versus Integration Flow

`make up` currently deploys with `enable_windows=false`, while the integration
workflow expects both SIEM and Windows outputs. That reflects phase differences,
but it should remain explicit in docs and operator expectations.

### Provisioning Complexity in Shell

The Bash and PowerShell provisioning scripts are readable, but they contain many
external package repositories, version pins, service states, and host-specific
assumptions. The existing `CLAUDE.md` guidance to validate provisioning locally
before cloud spin-up is important and should be treated as part of the engineering
process, not as optional advice.

### Vendored Third-Party Code Boundary

Vendored `pyhuman` is excluded from linting and formatting. That is a sensible
boundary, but any local patches to vendored code should be documented in
`provisioning/linux/human/VENDORED.md` so future maintainers know what is upstream
and what is range-specific.

### Integration Dependency on CrowdSentinel CLI

The E2E test installs `crowdsentinel-mcp-server` and calls `crowdsentinel hunt`.
That is the right end-to-end assertion for this project, but it means the range
repo is coupled to the downstream CLI behaviour and package availability. If the
CLI interface changes, the integration test will fail even if the range produced
good telemetry.

## Maintainer Mental Model

When changing this repo, think in four questions:

1. Does Terraform still create a constrained, ephemeral boundary?
2. Does provisioning still make telemetry land in ECS-compatible indices?
3. Does the generated attack or seed data carry enough ground truth to assert?
4. Does a cheap test catch the failure before a live AWS deploy?

Most good changes strengthen one of those answers. Most risky changes blur one
of the boundaries: infrastructure versus host vulnerability, free checks versus
paid checks, raw logs versus ECS telemetry, or generated noise versus deterministic
evidence.

## Suggested Reading Order for New Contributors

1. `README.md` for the user-facing purpose and workflow.
2. `CLAUDE.md` for local safety rules.
3. `Makefile` and `scripts/range.sh` for operator commands.
4. `terraform/main.tf` and `terraform/modules/network/main.tf` for the cloud
   boundary.
5. `terraform/modules/iam/main.tf` and `terraform/modules/provisioning/main.tf`
   for permissions, secrets, and artefact distribution.
6. `provisioning/linux/install.sh` for Linux telemetry and ES bootstrap.
7. `provisioning/windows/bootstrap.ps1` for Windows telemetry.
8. `range_tools/beats.py`, `range_tools/scenarios.py`, and `tests/unit/` for
   cheap validation.
9. `tests/integration/test_e2e_detection.py` for the live detection proof.
10. `docs/plans/2026-05-31-crowdsentinel-range-plan.md` for broader project
    context and phase history.
