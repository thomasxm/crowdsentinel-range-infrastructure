# CrowdSentinel Range — Adversary-Simulation Improvement Plan

> **Date:** 2026-06-27
> **Status:** Proposal / roadmap. No code changes yet.
> **Scope:** Concrete, low-barrier improvements to the *live* AWS range, grounded in
> current (2026) adversary-simulation tooling and in this repo's actual structure
> (`terraform/`, `provisioning/`, `scripts/`, `scenarios/`, `Makefile`).
> **Companion to:** [`2026-05-31-crowdsentinel-range-plan.md`](2026-05-31-crowdsentinel-range-plan.md)
> (this plan *continues* §11 "Future expansion", §12 "Companion backlog", and §14
> "Attack emulation Tier 2"; it does not fork them).

---

## 0. TL;DR — what to build, in priority order

| # | Initiative | New telemetry / capability | Value | Barrier | AWS $ | Phase |
|---|---|---|---|---|---|---|
| 1 | **Detection-coverage validation loop** (Sigma → ES + scorecard + ATT&CK Navigator) | Turns the range from "generates labelled telemetry" into "*measures detection coverage*" | ★★★★★ | Low | $0 (operator-side) | A |
| 2 | **More pre-recorded datasets** (OTRF Security-Datasets / Mordor) | Linux + cloud + benign corpora, ingested like the EVTX corpus | ★★★☆ | Low | $0 | A |
| 3 | **Named-APT scenario packs** (CTID Adversary Emulation Library → ART chains) | Chained, narrative APT emulation (APT29, FIN6, FIN7, Sandworm…) | ★★★★ | Low–Med | $0 | A |
| 4 | **Cloud control-plane telemetry** (Stratus Red Team → CloudTrail/GuardDuty/Flow Logs → ES) | An entirely new **cloud** detection dimension the range lacks today | ★★★★ | Med | Low | B |
| 5 | **Network telemetry** (Zeek-on-host + Flow-Logs-to-ES + dnscat2) | L7 conn/dns/http/tls + DNS-tunnel C2 — the biggest *non-AD* blind spot | ★★★★ | Med | Low | B |
| 6 | **Live-C2 beaconing** (Sliver intra-VPC; Caldera for autonomous chaining) | Real periodic beacon telemetry — the dimension ART cannot give | ★★★☆ | High | Med | C |
| 7 | **Minimal Active Directory** (1 self-run DC + BadBlood, gated `enable_ad`) | Kerberoast / AS-REP / DCSync / BloodHound telemetry | ★★★★ | High | Med–High | C |

**Do-first recommendation:** Initiatives **1 + 2 + 3** are all operator-side or pure-content,
cost ~$0, carry no ephemerality risk, and directly amplify the range's existing mission
("ground-truth-labelled telemetry → CrowdSentinel detects"). They should land before any
new AWS infrastructure.

---

## 1. Where the range stands today (baseline)

The range is already strong and well past MVP:

- **Hosts:** 1× Ubuntu SIEM (single-node Elasticsearch 8.x + Auditbeat/Filebeat/auditd/
  Sysmon-for-Linux + Velociraptor server) and 1× Windows Server 2022 victim (Sysmon +
  Winlogbeat 14 channels + Velociraptor agent), in an isolated, operator-only VPC.
- **Attack engine:** vendored Atomic Red Team (framework-free generated kill-chains, all 7
  LM stages, Linux + Windows) + PurpleSharp; Defender neutered by GPO.
- **Benign baseline:** vendored MITRE `pyhuman` (Linux).
- **DFIR:** Velociraptor on both hosts, ~25 collectors exposed to CrowdSentinel MCP.
- **Pre-baked corpora:** 278-file EVTX attack-sample set (37,365 events) + ~114k-event CEF
  SSH dataset.
- **Lifecycle:** `make up → attack → (investigate) → destroy`, fully ephemeral; rig
  auto-cleanup scrubs test-rig fingerprints while keeping genuine technique telemetry.

**Confirmed infra primitives already in place** (verified in `terraform/modules/network/`):

- **S3 gateway VPC endpoint** (`aws_vpc_endpoint.s3`) — free, route-table-only. This is the
  load-bearing primitive for cloud-log ingestion; we do **not** need NAT for it.
- **VPC Flow Logs already enabled** (`aws_flow_log.this`, `traffic_type = ALL`). Only the
  *ingestion into ES* is missing today.
- **Private subnet has no `0.0.0.0/0` route** — egress is via VPC endpoints only (the
  egress-lockdown constraint is real and must be respected by every initiative below).
- **Scenario schema already declares `expected_detections` + `ground_truth.techniques` +
  `sentinel`** per scenario (`scenarios/schema.json`) — i.e. the range already states, per
  scenario, which detection *should* fire. That is the natural anchor for Initiative 1.

---

## 2. Gap analysis — what comparable ranges have that we don't

Benchmarked against **Splunk Attack Range v5** (the closest open comparable), DetectionLab,
SimuLand, and MITRE/CTID content:

| Capability | Splunk Attack Range | This range | Gap → which initiative |
|---|---|---|---|
| Host telemetry (Sysmon/auditd/PowerShell) | ✅ | ✅ | — |
| ART atomics | ✅ | ✅ | — |
| Benign noise | (human) | ✅ pyhuman | — |
| DFIR/EDR | partial | ✅ Velociraptor | (ahead) |
| **Detection-coverage measurement** | partial (Splunk detections) | ❌ | **#1** |
| **Cloud control-plane attack telemetry** | partial | ❌ | **#4** |
| **Network telemetry (Zeek/Suricata)** | ✅ | ❌ (Sysmon net only) | **#5** |
| **Autonomous chained / named-APT emulation** | ✅ (Caldera, content) | ❌ (atomics only) | **#3, #6** |
| **Live C2 beaconing** | ✅ | ❌ | **#6** |
| **Active Directory + BadBlood** | ✅ | ❌ | **#7** |

The two biggest *realism* gaps are **Active Directory** and **live C2** — but those are also
the two highest-barrier additions. The two biggest *cheap* wins are a **detection-coverage
loop** and **cloud telemetry** (AWS-native, the range is literally on AWS).

---

## 3. Guiding constraints (non-negotiable — from `CLAUDE.md`)

Every initiative below is designed to honour these:

1. **Fully tear-down-able.** `make destroy` must leave nothing billing. No standing Lambda,
   no golden AMIs/snapshots, no orphaned warmup resources, **no un-deleted VPC
   Traffic-Mirroring sessions** (billed per-ENI-hour until *deleted*).
2. **Egress-restricted private subnet.** Anything that needs real outbound internet either
   gets baked at provision-time, runs through the **existing S3 gateway endpoint**, or runs
   **intra-VPC**. Tools that hard-require live internet egress at *runtime* are rejected or
   degraded (see flightsim, §5).
3. **Never run ART/atomics or live C2 on the operator machine.** Execution is range-only via
   `make attack*`. Locally we validate *installation/parsing* only.
4. **Validate provisioning in a local container before any cloud spin-up.** Every new
   `install.sh` / `bootstrap.ps1` step is dry-run in `docker run ubuntu:22.04` (or a Windows
   equivalent for parsing) before `make up`.
5. **Cost-sensitive & ephemeral by design.** Default profile stays lean; heavy additions (AD,
   live C2) are **opt-in behind Terraform flags** so the cheap range remains the default.

---

## 4. Phase A — operator-side wins (≈$0 AWS, low barrier)

> **Implementation status (2026-06-27, branch `feat/phase-a-adversary-sim-improvements`):
> Phase A is built and verified.** Initiative 1 (`make coverage` / `make coverage-evtx`,
> `range_tools/coverage.py`, `scripts/coverage.sh`, `scripts/fetch_sigma_rules.sh`),
> Initiative 2 (`make ingest-datasets`, `scripts/ingest_security_datasets.py`), and
> Initiative 3 (`scenarios/apt/*.yml`) are all implemented with unit tests. Verified
> end-to-end against a local Elasticsearch: the Sigma→ES loop scored real winlogbeat
> telemetry (detected T1003.001) and the OTRF ingester indexed 1,728 events across 6
> ATT&CK-labelled datasets. See §4.1–§4.3.

### Initiative 1 — Detection-coverage validation loop ⭐ (highest ROI)

**Problem.** The range generates *ground-truth-labelled* attack telemetry but never measures
*which detections actually fired*. The scenario schema already declares `expected_detections`
per scenario; the Tier-4 "money test" asserts one sentinel for one scenario. We generalise
that into a **coverage scorecard** across many scenarios + the full SigmaHQ ruleset.

**Tools (all current, maintained, operator-side):**

- **sigma-cli + pySigma-backend-elasticsearch** (SigmaHQ, v2.1.0, Jun 2026). Compile
  SigmaHQ rules → **Lucene** queries (most battle-tested output; use EQL only for sequence
  rules — the ES|QL backend's correlation uses fixed `DATE_TRUNC` buckets and can false-
  negative across boundaries). ~3,750 ATT&CK-tagged rules available.
- **Invoke-AtomicRedTeam Attire logger** (`-LoggingModule Attire-ExecutionLogger`) → JSON
  `{technique_id, start_time, end_time}` per atomic = the ground-truth "what ran" feed and
  the ES search window.
- **Hayabusa** (Rust) for a one-command ATT&CK scorecard over the **existing EVTX corpus**.
- **Zircolite** (auto-detects ECS) for running Sigma against **ES-exported JSONL** of the
  kill-chain window — cleanest "Sigma over live ES data" with no query-translation code.
- **ATT&CK Navigator layer JSON** (~30 lines) to visualise *ran* (blue) vs *detected*
  (green) vs *missed* (red).

**The loop (simplest viable path, ~1 day to wire):**

1. Run kill-chain as today, with Attire JSON logging on → ground-truth `{tXXXX, window}`.
2. `sigma convert -t elasticsearch -f lucene -p ecs_windows` (+ linux / `ecs_zeek_beats`
   pipelines), keeping each rule's `attack.tXXXX` tag.
3. For each compiled query, hit ES `_search` scoped to `winlogbeat-*`/`auditbeat-*`/
   `filebeat-*` + the window. ≥1 hit on a rule tagged `tXXXX` = detection fired for `tXXXX`.
4. `coverage% = distinct(techniques_detected) / distinct(techniques_run)`.
5. Emit a Navigator layer + a per-technique pass/fail table.

**Repo integration:**

- New `range_tools/coverage.py` (compile → search → score → Navigator layer); reuse the
  ES client style in `scripts/evtx_bulk_ingest.py`.
- New `scripts/coverage/` for vendored, pinned Sigma rule snapshot (or pull pySigma via `uv`
  in `pyproject.toml` dev group — no vendoring drift).
- New Makefile targets: `make coverage` (live ES, post-attack), `make coverage-evtx`
  (Hayabusa over the EVTX corpus). Both **free, no AWS**.
- Extend `scenarios/*.yml`: the existing `expected_detections` becomes machine-checked.
- This realises backlog items §12 ("Sigma→ES|QL/EQL/Lucene compilation", "detection-as-code
  validation loop", "ATT&CK Navigator layer export").

**Gotchas.** Not all Sigma rules map cleanly to ECS — expect a skip rate; pin the pipeline
per source. **Elastic's prebuilt detection *engine* is Kibana-only** and cannot run on our
bare ES — so "real rules firing" must come from Sigma-compiled-to-ES queries we execute
ourselves, not from Elastic's engine. (We can still *mine* `elastic/detection-rules` for the
raw EQL/Lucene queries + ATT&CK tags and run those the same way.)

---

### Initiative 2 — More pre-recorded datasets (OTRF Security-Datasets)

**Problem.** Pre-baked corpora today = EVTX (Windows) + CEF SSH. No Linux/cloud/benign
variety for hunting practice and for exercising the coverage loop against known-good data.

**Tool.** **OTRF Security-Datasets** (the maintained successor to Mordor): Windows + Linux +
cloud host/network logs as ATT&CK-mapped JSON, **with a bundled ES shipper**
(`scripts/data-shippers/Mordor-Elastic.py`, `--url`, default index `winlogbeat-mordor`).

**Repo integration.**

- New `scripts/ingest_security_datasets.py` mirroring `scripts/evtx_bulk_ingest.py`
  (download pinned dataset list → normalise index name → bulk-ingest via the tunnel).
- New Makefile target `make ingest-datasets` + a `range.sh` subcommand, matching the
  existing `make ingest-evtx` pattern.
- Keep these in their own `securitydatasets-*` indices so they never collide with live
  `winlogbeat-*` and are never touched by `attack-cleanup` (same isolation policy as
  `evtx-attack-samples`).

**Gotchas.** Datasets are Sysmon/winlogbeat-shaped JSON — confirm field mapping vs our index
template before counting on ECS fields. Low effort, fully additive, zero AWS/egress.

---

### Initiative 3 — Named-APT scenario packs (CTID Adversary Emulation Library)

**Problem.** The range fires individual atomics across the kill-chain, but has no *named,
chained APT narrative* (the thing that makes an investigation feel like a real intrusion).

**Tool / content.** **MITRE/CTID Center for Threat-Informed Defense — Adversary Emulation
Library** (Apache-2.0, safe to vendor): 12 full named-APT plans (APT29, Carbanak, FIN6,
FIN7, menuPass, OceanLotus, OilRig, Sandworm, Turla, Wizard Spider, Blind Eagle) + 12
micro-emulation plans (process injection, DLL sideloading, AD enumeration, web shells, …).
Each step is described **by ATT&CK technique ID**.

**Approach (pure content, no new infra).** Hand-map each plan's per-step ATT&CK IDs onto the
ART atomics we already vendor → produce one chained scenario per APT. E.g. FIN6 ≈
T1566 → T1059 → T1003 → T1048 mapped to the corresponding atomics. The same CTID
machine-readable plans drop straight into Caldera later (Initiative 6), so the mapping is not
throwaway work.

**Repo integration.**

- New `scenarios/apt/<name>.yml` manifests (the existing schema already supports multi-step
  `kill_chain` + `mitre_techniques` + `ground_truth` + `expected_detections` + `sentinel`).
- Extend the existing generators (`provisioning/linux/attack/generate-killchain.py`,
  `provisioning/windows/attack/generate-killchain-windows.py`) to emit per-APT chains, reusing
  the `make gen-killchain` pinned-ART machinery.
- Each chain ends with the coverage assertion from Initiative 1 → "did we detect APT29's
  credential-access stage?" becomes a measured number.

**Gotchas.** CTID plans assume real/custom tooling; the ART mapping is *approximate* emulation,
not byte-for-byte. Keep the destructive-test exclusion policy (only pinned, verified-safe test
numbers — never a bare technique).

---

## 5. Phase B — new telemetry dimensions (low AWS $, medium barrier)

### Initiative 4 — Cloud control-plane attack telemetry (Stratus Red Team → ES)

**Problem.** The range is *on AWS* but produces **zero cloud/control-plane telemetry**. A
modern SOC must detect CloudTrail/IAM/S3/GuardDuty attacks. This is the single most
"on-theme" new dimension we can add.

**Attack tool.** **Stratus Red Team** (Datadog, v2.33.x, very active) — "ATT&CK for cloud",
single Go binary, ~52 AWS techniques (cred theft, `StopLogging`/`DeleteTrail`, S3 ransomware,
console-login-without-MFA, etc.). Crucially it has a built-in
**`warmup → detonate → revert → cleanup`** lifecycle (embedded Terraform) that maps cleanly
onto `make attack` / `make destroy`.

**Ingestion path (cheapest, fully ephemeral — leverages existing primitives).**
**Filebeat `aws` module, direct S3 poll**, output to local ES:

- Enable **CloudTrail → S3** (multi-region; security §13 of the base plan already wants this)
  and route the **already-enabled VPC Flow Logs → S3**.
- Filebeat reads those buckets through the **existing free S3 gateway endpoint**, using the
  instance profile (creds via IMDS — avoids needing an STS endpoint).
- **No NAT, no SQS, no Lambda, no Fleet, no Kibana.** This is the key practicality finding:
  the direct-poll mode needs only the S3 gateway endpoint we already have.
- **GuardDuty** (optional): EventBridge rule → S3, polled by the same Filebeat.

**Repo integration.**

- Terraform: new `terraform/modules/` resources for CloudTrail→S3, Flow-Logs→S3 destination,
  scoped read policy on the instance profile (ARN-scoped, no `Resource:*` — Tier-2 test
  already asserts this pattern). Gate behind `enable_cloud_telemetry` (default on — it's
  cheap; turn off for the absolute-minimum profile).
- Provisioning: extend `provisioning/linux/filebeat.yml.j2` (currently `system` module only)
  with the `aws` module filesets.
- New Makefile targets: `make attack-cloud` (stratus detonate → assert → revert) and
  `make attack-cloud-cleanup`. Run Stratus **operator-side / from a scoped throwaway role**
  (it effectively wants admin — do not grant the range instance profile that).
- **Teardown discipline:** `stratus cleanup --all` **must** run before `make destroy` (and be
  wired into the destroy path) to avoid orphaned warmup resources.

**Gotchas.** Stratus needs broad IAM in a **sandbox/throwaway account** — fits the "dedicated
account" requirement from the base plan's §13 (M-3). Its first run downloads Terraform + the
AWS provider into `~/.stratus-red-team` — pre-stage it. Filebeat aws module has no GuardDuty
fileset (parse via the generic `aws-s3` input).

---

### Initiative 5 — Network telemetry (Zeek-on-host + Flow Logs + dnscat2)

**Problem.** Network visibility is Sysmon-EID-3 only — no protocol-level (DNS/HTTP/TLS) or
flow telemetry. This is the biggest *non-AD* blind spot.

**Tools, ranked by barrier:**

1. **Zeek on the Linux host** (lowest barrier, default choice). Install Zeek, ship via the
   **Filebeat Zeek module** → full L3–L7: `conn`/`dns`/`http`/`ssl`/`x509`/`notice`. No new
   standing AWS artifacts; fully `make destroy`-able. **Bake Zeek into provisioning** (apt at
   `make up`) — and **validate the apt/install steps in `docker run ubuntu:22.04` first** per
   `CLAUDE.md`. It only sees its own NIC, which is fine for SIEM-box-originated traffic.
2. **VPC Flow Logs → ES** (cheap complement). Flow Logs are *already enabled*; just route to
   S3 and pick up with the Initiative-4 Filebeat aws module. L3/L4 only — a baseline, not a
   substitute for Zeek.
3. **dnscat2 (both ends in-VPC)** for genuine **DNS-tunnel C2 telemetry** with zero internet:
   server on the SIEM box, client on the Windows victim, direct mode
   (`--dns server=<vpc_ip>,port=53`). New `make attack-c2-dns` target; vendored + pinned.

**Rejected / degraded:**

- **VPC Traffic Mirroring → Zeek sink** — would give agentless L7 of the *Windows victim's*
  wire traffic, but it requires a dedicated Nitro sensor instance + mirror session billed
  **per-ENI-hour until the session is deleted** (an ephemerality footgun) + cross-AZ
  transfer. Defer; only justified if we specifically need agentless Windows L7 capture.
- **flightsim (AlphaSOC)** — **rejected for our subnet.** ~13/15 modules hard-require real
  internet egress and there is no local-sink redirect flag; only `dga` (fires high-entropy
  domains at the local resolver) and `scan` (TEST-NET ranges) work without punching an egress
  hole. dnscat2 covers the realistic-DNS-C2 use case far better in-VPC.

---

## 6. Phase C — high-realism, high-barrier (opt-in, gated)

### Initiative 6 — Live-C2 beaconing (Sliver first; Caldera for autonomous chaining)

**Problem.** ART gives *technique* telemetry but never a live, periodic **beacon** — the
single most detection-relevant C2 signal. The base plan defers this as "Tier 2 / Caldera".

**The hard constraint.** The victim is private-subnet + SSM-only. It **cannot** beacon to an
internet C2, and SSM is not a reverse-C2 transport. **Solution: host the C2 listener *inside
the VPC*; the victim beacons to its internal IP; the operator reaches the C2 console over an
`aws ssm start-session` port-forward.** Fully contained, egress-locked, terraform-ephemeral.

**Tool choice:**

- **Sliver** (BishopFox, v1.7.x, very active) — *recommended first*. Single Go binary, no
  Docker/DB, smallest footprint (server a few hundred MB RAM, implant ~few MB), mTLS/HTTP(S)/
  DNS beacons with jitter. Easiest to host intra-VPC and reach over SSM. Widely abused in the
  wild → excellent detection target.
- **MITRE Caldera** (v5.3.x, pin **≥ v5.1.0** for CVE-2025-27364) — adopt *only* when we want
  **autonomous, chained** emulation. Its `atomic` plugin imports our existing ART content and
  its `human` plugin is the same `pyhuman` engine we already vendor — so it reuses both. But
  the server wants **8 GB / 2 CPU to itself** → give it its own box; **do not co-locate with
  Elasticsearch** (the 8 GB OOM note applies). Mythic/Havoc are heavier/GUI-bound — skip.

**Repo integration.** New gated Terraform flag `enable_c2` (default off). Provisioning to
drop the Sliver server on an intra-VPC box and an implant on the victim beaconing to the
internal listener. New `make attack-c2` target. **Dual-use:** keep strictly range-only,
egress-locked, ephemeral — exactly what the `CLAUDE.md` "range-only execution" rule exists
for.

---

### Initiative 7 — Minimal Active Directory (gated `enable_ad`)

**Problem.** No AD = no Kerberoasting / AS-REP roasting / DCSync / BloodHound telemetry —
the richest Windows-attack surface a SOC trains on, and the biggest single gap vs Splunk
Attack Range.

**Smallest viable spec (recommended if/when we do AD):**

- **+1 EC2 Windows Server** (t3.medium/large) promoted to a **single-DC forest**;
  **reuse the existing Windows victim as the domain-joined workstation**.
- **BadBlood** (davidprowe) run once in provisioning → thousands of realistic users/groups/
  OUs/ACLs → instant Kerberoastable / AS-REP-able / ACL-abuse surface.
- Ship DC telemetry (Security 4768/4769/4624/4662 + Sysmon + LDAP ETW) via the same
  Winlogbeat we already use.
- **~1 extra VM, ~4–8 GB RAM, ~15–30 min added build, ~$0.10/hr (only while up, fully
  destroyed by `make destroy`).**
- **Gate behind `enable_ad = false`** so the lean, cheap range stays the default and AD is an
  opt-in profile.

**Yields:** Kerberoasting (4769 RC4 `0x17`), AS-REP roasting (4768 pre-auth type 0), DCSync
(4662 DS-Replication GUIDs), BloodHound/SharpHound (LDAP storm + Sysmon EID 3 fan-out),
golden/silver-ticket anomalies. Pair with **PurpleSharp** (already vendored) for AD-aware TTP
execution.

**Rejected alternatives:**

- **AWS Managed Microsoft AD** — *wrong tool*: no host/event-log access to the managed DCs (a
  detection range needs the DC logs), forces 2 DCs, harder to tear down cleanly.
- **Full GOAD on AWS** — 5–6 VMs, 2–3 hr builds, fragile re-provision, and LLMNR/NBNS/
  poisoning attacks don't work in the AWS network model. GOAD belongs on the future
  **Ludus/Proxmox** path (base plan §11), not the ephemeral AWS range.

**Why this is still "later".** Windows-license-hours + a second always-on Windows box raise
per-cycle spend; DC promote→reboot→domain-join introduces ordering/retry fragility into the
10–15 min cloud build the project already flags. AD is *additive surface, not a
prerequisite* — defer behind the flag until Phase A/B value is banked.

---

## 7. Suggested sequencing & definition-of-done

| Phase | Initiatives | Gate to start | DoD |
|---|---|---|---|
| **A** | 1, 2, 3 | none (operator-side) | `make coverage` emits a Navigator layer + coverage% against a live `make attack`; ≥2 named-APT chains run; OTRF datasets ingested into isolated indices |
| **B** | 4, 5 | Phase A merged | CloudTrail + Flow Logs + Zeek visible in ES; `make attack-cloud` detonates & reverts; Sigma cloud/network rules fold into the coverage scorecard |
| **C** | 6, then 7 | Phase B merged + explicit sign-off (cost/dual-use) | `enable_c2` / `enable_ad` profiles build & destroy cleanly; beacon + AD telemetry detected by the coverage loop |

Each phase is independently shippable and leaves the range fully tear-down-able.

---

## 8. Risks, gotchas & non-goals

**Ephemerality footguns to actively avoid:** standing Lambda (Elastic Serverless Forwarder —
*don't*; use Filebeat direct-poll), CloudGoat-style standing vulnerable infra, un-reverted
Stratus warmups (`stratus cleanup --all` before destroy), un-deleted Traffic-Mirroring
sessions, AWS Managed AD's opaque always-on DCs.

**Egress footguns:** anything assuming runtime internet on the private subnet will silently
time out. Route everything through the existing S3 gateway endpoint, bake at provision time
(validated in a container first), or keep it intra-VPC.

**Validate-locally-first (`CLAUDE.md`):** every new `install.sh` / provisioning step (Zeek
apt, Stratus pre-stage, dataset shippers, dnscat2 build) gets dry-run in
`docker run ubuntu:22.04` before any `make up`.

**Non-goals (explicitly out of scope here):** moving off AWS to Proxmox/Ludus (base plan
§11); golden AMIs/Packer (base plan §15 — deferred tech debt, do not build); commercial BAS
(AttackIQ/SafeBreach/Cymulate); full GOAD on AWS.

---

## 9. Tool reference (researched 2026-06-27)

| Tool | Role | Status | License |
|---|---|---|---|
| sigma-cli + pySigma-backend-elasticsearch | Sigma → ES queries | v2.1.0 (Jun 2026), active | OSS |
| Hayabusa / Zircolite / Chainsaw | Offline Sigma scanners (EVTX / ECS-JSON) | active | OSS |
| ATT&CK Navigator | Coverage heatmap | active (layer spec v4.5) | Apache-2.0 |
| OTRF Security-Datasets | Pre-recorded ATT&CK datasets + ES shipper | active | GPL/CC |
| CTID Adversary Emulation Library | Named-APT emulation content | active | Apache-2.0 |
| Stratus Red Team | Cloud attack emulation (AWS) | v2.33.x, very active | Apache-2.0 |
| Filebeat `aws`/`zeek` modules | CloudTrail/Flow/Zeek → ES | GA | Elastic |
| Zeek | Network L3–L7 sensor | active | BSD |
| dnscat2 | In-VPC DNS-tunnel C2 | stable | GPL |
| Sliver | Lightweight live C2 | v1.7.x, very active | GPL |
| MITRE Caldera | Autonomous chained emulation | v5.3.x (pin ≥5.1.0) | Apache-2.0 |
| BadBlood | AD population | active | MIT |
| VECTR / DeTT&CT | Coverage tracking (optional, later) | active | OSS |

*flightsim — rejected for this subnet (runtime-egress dependency). AWS Managed AD / full GOAD
on AWS / Elastic Serverless Forwarder / VPC Traffic Mirroring — deferred or rejected on
ephemerality/cost grounds (see §5–§7).*
