# CrowdSentinel Range — Black Hat / DEF CON Tooling Research & Improvement Plan

> **Date:** 2026-07-18
> **Status:** Proposal / research roadmap. No code changes yet — this reconciles the 2026-07-04 draft with architecture review.
> **Scope:** The **detection, deception, DFIR-analysis, and cloud-labelling** layers that the [2026-06-27 adversary-sim plan](2026-06-27-adversary-sim-range-improvements.md) leaves open. It **continues** that plan and does **not** re-propose Stratus, Zeek+Flow-Logs, dnscat2, Sliver/Caldera, minimal-AD, or the CTID packs. Every item is real, maintained, and fits the **egress-locked, fully-ephemeral, RAM-constrained** AWS range (`CLAUDE.md`).
> **Grounded in:** `Makefile` (`coverage`, `coverage-evtx`, `ingest-*`, `attack*`, `attack-cleanup`, `vr-*`, `connect`), `scripts/coverage.sh` (Linux-gap admission, lines ~74–84) + `range_tools/coverage.py`, `scripts/scrub_attack_telemetry.py`, `provisioning/{linux/install.sh,linux/filebeat.yml.j2,windows/bootstrap.ps1,windows/attack-tools.ps1}`, `terraform/modules/{network,provisioning,artifacts}`, `scenarios/schema.json` (`expected_detections`, `ground_truth.techniques`), the S3-bundle staging path, and the range's existing sensors: single-node ES 8.x, **Auditbeat auditd module** (with OS `auditd` deliberately **disabled**), **Sysmon-for-Linux (eBPF)**, Winlogbeat 14 channels, and Velociraptor on both hosts.

---

## 0. What changed from the draft (reconciliation summary)

The review found five things the draft got materially wrong; all are fixed below.

1. **LAUREL is rejected, not adopted.** `install.sh` disables the OS `auditd` daemon on purpose (the kernel audit netlink is single-consumer and Auditbeat's auditd module owns it). LAUREL is an `audispd` plugin that *requires* `auditd` running — so it is a **rip-and-replace of Auditbeat**, not a complement, and it would be a **third** Linux process sensor alongside Sysmon-for-Linux (eBPF). The coverage.sh Linux gap is closed far more cheaply by a **pySigma pipeline over the existing `sysmon-linux` source** (D2).
2. **No aggregate RAM budget existed.** Every heavy add was flagged "spike the footprint" individually and nobody summed them on an already-OOM-prone 8 GB box. §3.0 now gives one explicit per-host budget and a `range_instance_size` Terraform flag; heavy containers move operator-side or behind that flag.
3. **Over-claims corrected:** Chainsaw does **not** timeline Amcache/registry/Shellbags (D1 now pairs it with RegRipper + Velociraptor-VQL); MSTICpy has **no first-class Elasticsearch provider** (D5 now sells the offline-Velociraptor + viz value, ES = DIY pandas); AtomicTestHarnesses is a **separate PowerShell module** needing new harness wiring (E2); elastic/detection-rules barrier is **Med–High** because `evtx-attack-samples` is a non-ECS index EQL silently matches zero against (D6); Beelzebub just needs **Filebeat**, not RabbitMQ (E1).
4. **Re-phasing:** **NetExec** is largely inert without a domain → moved to the AD annex (Phase I). **Empire** is a $0 high-Sigma-surface win needing only intra-VPC PowerShell → pulled forward to Phase E. The **Invictus-AWS "pre-baked corpus" premise is unverified/mis-attributed** (Invictus-AWS is an AWS IR **collector**, not a Sigma+CloudTrail dataset) → the cloud content-ingest entry point is re-based on the **already-vendored OTRF Security-Datasets AWS/CloudTrail subset** (D7), and Invictus-AWS moves to deferred.
5. **De-inflation & net-new categories:** overlap/pilot items (Timesketch+LogonTracer, Garuda, Kunai) are demoted to the Appendix so the genuine top items aren't diluted; three missing egress-safe DFIR classes are added — **memory forensics (Volatility3)**, **YARA-at-scale**, and **signature IDS (Suricata + ET Open)**.

---

## 1. TL;DR — priority table

Ordered by *value ÷ barrier*; operator-side / $0 wins first. Stars are value.

| # | Initiative | Tool(s) | New capability | Value | Barrier | AWS $ | Phase |
|---|---|---|---|---|---|---|---|
| 1 | **Forensic-artefact hunting & timelining** | **Chainsaw** + RegRipper + Velociraptor-VQL | Chainsaw does MFT + (`analyse`) Shimcache/SRUM + bundled Sigma over EVTX; RegRipper/VQL cover the **Amcache/registry/Shellbags** half Chainsaw can't — evidence classes the event-log-only loop never touches | ★★★★★ | Low | $0 | D |
| 2 | **Linux side of `make coverage`** | **pySigma pipeline over existing `sysmon-linux`** | Scores the *Linux* half of the detection loop by reusing the eBPF Sysmon-for-Linux source already shipped — no new sensor (this is "LAUREL, done right") | ★★★★★ | Low–Med | $0 | D |
| 3 | **Memory forensics (net-new class)** | **Volatility3** | Offline RAM analysis over Velociraptor-acquired memory images — the highest-value DFIR artefact class, absent from both plans | ★★★★☆ | Low | $0 | D |
| 4 | **YARA at scale (net-new class)** | **YARA-Forge / Signature-Base + Velociraptor YARA / Loki** | Curated offline YARA over Velociraptor loot + the 278-file EVTX corpus, via the YARA engine Velociraptor already ships | ★★★★☆ | Low | $0 | D |
| 5 | **Deception telemetry (net-new class)** | **OpenCanary** (adopt) + **Beelzebub** (pilot) | Near-zero-FP tripwire the instant a kill-chain touches a fake service — a guaranteed true-positive to validate Sigma | ★★★★★ | Low | $0 | E |
| 6 | **Ground-truth detection validation** | **AtomicTestHarnesses** | Structured "did the technique *actually* fire" telemetry so a coverage miss is a provable TP/FN, not "did the atomic exit 0" | ★★★★☆ | Med | $0 | E |
| 7 | **Cloud detection scorecard** | **Suzaku** | "Hayabusa-for-cloud": offline Sigma-over-CloudTrail timeline/scorecard — same Yamato lineage the range already trusts | ★★★★☆ | Low | Low | H |
| 8 | **Reproducible notebook analytics** | **MSTICpy** | Off-box Jupyter huntbooks: offline Velociraptor-collection analysis + process-tree/timeline viz (ES = DIY pandas over the tunnel) | ★★★★☆ | Low | $0 | D |
| 9 | **Loud, high-Sigma-surface C2** | **Empire** (BC-SECURITY) | PowerShell/WMI C2 that a huge fraction of public Sigma was written against; needs only intra-VPC PowerShell — $0, no C2 infra | ★★★★☆ | Low–Med | $0 | E |
| 10 | **Second, native ES ruleset** | **elastic/detection-rules** | 1000+ EQL/ES\|QL/KQL rules in the range's own query languages, complementing pySigma-translated Sigma | ★★★☆ | **Med–High** | $0 | D |
| 11 | **Cloud content ingest ($0)** | **OTRF Security-Datasets AWS/CloudTrail subset** | Pre-baked CloudTrail attack data (already vendored) scored through the existing pySigma→ES loop — stands up the cloud dimension with **no Stratus** | ★★★★☆ | Low | $0 | D |
| 12 | **Per-user LM/DA timelines** | **Velociraptor_LMDA** *(verify-gated)* | VQL artefacts normalising Shellbags/Jumplists/LNK/registry into per-user narratives in the MCP loop | ★★★☆ | Low | $0 | D |
| 13 | **Higher-fidelity benign baseline** | **GHOSTS** | Persona NPCs (Office/PowerShell/SSH) — richer FP noise than pyhuman (web NPCs degrade under egress-lock) | ★★★☆ | Med | $0 | E |
| 14 | **Network beacon detection** *(rides Phase-B Zeek)* | **JA4+** + **RITA v5** + **Suricata/ET-Open** (+ SLIPS) | Passive fingerprints + statistical beacon scoring **+ a signature-IDS layer** over the same pcap — the detection half the C2 plan lacks | ★★★★☆ | Med | Low | F |
| 15 | **C2 telemetry diversity** *(rides Phase-C live-C2 gate)* | **Merlin (QUIC)** + **NimPlant/BOAZ** + **BeaconatorC2** *(CS-collision verify-gated)* | QUIC/HTTP-3 and uncommon-language on-host artefacts beyond Sliver | ★★★☆ | Med–High | Low | G |
| 16 | **Cloud hunt / labelling** *(rides Phase-B Stratus/CloudTrail)* | **Grimoire** + **CloudGrappler** + **CloudFox/Pacu** | UUID-labelled per-technique datasets, actor-TTP hunts, richer mutating telemetry (safe-module allowlist) | ★★★☆ | Med | Low | H |
| 17 | **AD attack-surface & analysis annex** *(rides Phase-C `enable_ad`)* | vulnerable-AD, **NetExec**, PowerHuntShares, BloodHound CE, Rubeus, (ADCS: Certipy+Locksmith) | Exploitable misconfigs, real lateral movement/cred-access, attack-path graphs, ADCS telemetry | ★★★★☆ | High | Med | I |

---

## 2. What is genuinely NEW here (vs the 2026-06-27 adversary-sim plan)

The prior plan built the **generation + coverage-scoring** spine (Sigma→ES loop, OTRF datasets, CTID APT packs) and *proposed* more **attack generators** (Stratus, Zeek+Flow-Logs, dnscat2, Sliver, Caldera, minimal-AD). Every item below is a **layer that plan does not contain**:

1. **Deception as a telemetry class (zero today).** OpenCanary/Beelzebub give near-zero-FP tripwire alerts and clean ground-truth positives.
2. **DFIR beyond event logs.** The 06-27 loop is event-log-centric. Chainsaw + RegRipper/VQL (filesystem/execution/registry timelines), **Volatility3 (memory)**, **YARA-at-scale (loot scanning)**, and Velociraptor_LMDA turn the artefacts Velociraptor **already collects** into evidence — a whole DFIR analytic tier the range lacks.
3. **The *detection half* of the C2 program.** 06-27 *generates* C2 but ships no beacon analytic. JA4+ (on-the-wire fingerprints) + RITA (statistical jitter/interval/long-conn/DNS-tunnel scoring) + **Suricata/ET-Open (signatures)** close exactly that gap over the same Zeek-tapped pcap.
4. **Ground-truth for the coverage scorecard.** `scenarios/schema.json` declares `expected_detections`/`ground_truth` but nothing confirms a technique fired. AtomicTestHarnesses returns structured success telemetry → real TP/FN.
5. **The Linux side of `make coverage`.** `coverage.sh` (§74–84) admits there is no pySigma pipeline for Linux, so only `winlogbeat-*` is scored. A pipeline over the **existing `sysmon-linux`** source closes it with no new sensor.
6. **Off-box, reproducible analytics.** MSTICpy huntbooks + elastic/detection-rules' native EQL/ES|QL give versionable content, complementing NL-over-MCP.
7. **A better benign baseline.** GHOSTS' persona NPCs upgrade pyhuman's browse/search/download.
8. **The cloud *analysis/labelling* half.** 06-27 proposes Stratus (*generation*). Suzaku (Sigma-over-CloudTrail), the OTRF CloudTrail corpus ($0 ingest), Grimoire (UUID labelling), CloudGrappler (actor TTPs) are the *detection/labelling* layer it omits.
9. **C2 diversity for detection engineering.** Empire (loud, max Sigma surface), Merlin (QUIC/HTTP-3, a transport neither plan covers), NimPlant/BOAZ (uncommon-language on-host artefacts).

---

## 3. Per-initiative detail

Convention: **Plug-in** = exact repo touch-points; **Constraints** = teardownable / egress-locked / range-only / cost / validate-in-docker.

### 3.0 On-box RAM budget — MANDATORY gate before any on-box add

MEMORY.md records that the 8 GB `t3.large` SIEM box **OOM-crashes under concurrent load**. Single-node ES 8.x alone reserves ~2–4 GB heap; Auditbeat/Filebeat/Winlogbeat/Sysmon-for-Linux/Velociraptor-server consume the rest of comfortable headroom. Therefore, **on the default lean box the on-box additions that fit are the light daemons only**: OpenCanary, Empire listener (transient), a pySigma pipeline (operator-side compute). Everything memory-heavy is **operator-side or behind a new `range_instance_size` Terraform flag** (default `t3.large`; opt-in `t3.xlarge`/`t3.2xlarge`), never silently co-resident:

| Component | Approx. resident cost | Placement |
|---|---|---|
| RITA v5 **ClickHouse** container | ~1–2 GB | operator-side, or `range_instance_size` |
| SLIPS (Redis + engine) | **4 GB+** | operator-side, or `range_instance_size` |
| Canarytokens **self-hosted** (frontend+switchboard+redis+NS) | ~1–2 GB + DNS delegation | **operator-side / off-box** (see E1) |
| GHOSTS .NET **API server** | ~0.5–1 GB | co-resident only if flagged; else clients-only |
| Neo4j+Postgres (BloodHound/AD Miner) | ~2 GB+ | operator-side (Phase I) |
| Timesketch stack (OpenSearch+PG+Redis+nginx) | **heavy** | operator-side only (Appendix) |

**Rule:** no phase ships an on-box container without first subtracting it from this budget and, if it doesn't fit, gating it behind `range_instance_size` or relocating it operator-side. `make destroy` must still leave zero residue for every placement.

---

### Phase D — operator-side & content wins (≈$0 AWS, low barrier) — do first

#### D1. Chainsaw (+ RegRipper + Velociraptor-VQL) — forensic-artefact timelining ⭐
- **Problem:** the range hunts only event logs; Velociraptor already pulls MFT, Shimcache/Amcache, SRUM, registry hives and Shellbags but nothing turns that loot into a timeline.
- **Tools + why (corrected):** **Chainsaw** (single static Rust binary, WithSecure) parses **EVTX + MFT** and, via `chainsaw analyse`, **Shimcache and SRUM**, and runs bundled Sigma. It does **not** timeline **Amcache, registry hives, or Shellbags** — that half is covered by **RegRipper** (registry/Amcache) and the **Velociraptor VQL** artefacts already on-box (Shellbags/registry). Together they span the artefact classes the headline promises.
- **Plug-in:** vendor the Chainsaw binary + Sigma and RegRipper into the S3 bundle (`terraform/modules/provisioning`); add `make hunt-artifacts ARTEFACTS=/path` mirroring `make coverage-evtx` in `scripts/`. Output is a timeline file alongside `.coverage-report*`, fed to the CrowdSentinel MCP loop as a pre-computed pivot surface. Registry/Amcache/Shellbags come from the Velociraptor collection + RegRipper pass.
- **Constraints:** teardownable (binaries, no infra); egress-locked (fully offline, baked at provision); range-only N/A (defensive analyser, safe on operator/SIEM box); cost $0; **validate-in-docker** (`docker run ubuntu:22.04`, run over a sample EVTX + a hive to confirm parse).
- **Barrier:** Low. **AWS $:** $0.

#### D2. Linux Sigma pipeline over the existing `sysmon-linux` source — closes the coverage.sh gap ⭐ (this replaces the draft's LAUREL)
- **Problem:** `coverage.sh` (§74–84) has no pySigma pipeline for Linux, so Sigma's Linux rules report false misses and only `winlogbeat-*` is scored.
- **Why not a new sensor:** the range **already emits Sysmon-for-Linux (eBPF)** ProcessCreate/NetworkConnect/FileCreate to a clean `sysmon-linux` Filebeat source. Sigma's Linux `process_creation` logsource maps to Sysmon-for-Linux **far more directly** than to auditd argv. Adding LAUREL would be a *third* sensor **and** would require re-enabling OS `auditd` — which `install.sh` disables by design (single-consumer kernel netlink already owned by Auditbeat). So the cheapest, architecture-preserving fix is a **pySigma pipeline + field-mapping over `sysmon-linux`**, not a new daemon.
- **Plug-in:** author a pySigma processing-pipeline mapping the Sigma `linux/process_creation` (and `network_connection`, `file_event`) fields to the `sysmon-linux` ECS fields; wire it into `range_tools/coverage.py` + `scripts/coverage.sh` so `make coverage INDICES=sysmon-linux-*` scores Linux. Keep Auditbeat's auditd module untouched as the secondary source.
- **Constraints:** teardownable (operator-side pipeline + config); egress-locked (offline against ES via the `make connect` tunnel); range-only N/A; cost $0; validate-in-docker N/A (query/pipeline authoring). **No architecture change to the box.**
- **Barrier:** Low–Med (pipeline authoring + field validation). **AWS $:** $0.

#### D3. Volatility3 — memory forensics over Velociraptor-acquired RAM ⭐ (net-new class)
- **Problem:** the highest-value DFIR artefact class — memory — is absent from both plans, despite Velociraptor being able to acquire it (`Windows.Memory.Acquisition`).
- **Tool + why:** Volatility3 (Volatility Foundation, Python) runs fully offline over a raw memory image: process trees, injected code, network artefacts, hollowing/malfind — evidence no event-log or on-disk artefact exposes.
- **Plug-in:** operator-side only. Add `make forensics-mem IMAGE=/path` that runs a curated Volatility3 plugin set over a memory image exported from a Velociraptor collection (`.vr/`); emit findings into the MCP loop / a report file. Symbol tables (ISF) baked at provision so no runtime download.
- **Constraints:** teardownable (operator-side, nothing in AWS); egress-locked (bake the symbol packs — no runtime symbol fetch); range-only (analysis only); cost $0; validate-in-docker N/A (operator-side).
- **Barrier:** Low. **AWS $:** $0.

#### D4. YARA at scale — YARA-Forge / Signature-Base + Velociraptor YARA / Loki ⭐ (net-new class)
- **Problem:** no curated YARA scanning of Velociraptor loot or the EVTX corpus, despite Velociraptor shipping a YARA engine.
- **Tool + why:** **YARA-Forge** (Neo23x0, deduplicated/quality-tiered rule packs) + **Signature-Base**, run either via **Velociraptor's built-in YARA VQL** on-box or **Loki/THOR-Lite** operator-side over exported loot. A $0 signature-DFIR win with zero standing infra.
- **Plug-in:** bake a pinned YARA-Forge release into the S3 bundle; add a Velociraptor VQL artefact (`Custom.Yara.Loot`) and/or `make hunt-yara TARGET=/path` operator-side; findings feed the MCP loop.
- **Constraints:** teardownable (rules + engine, no infra); egress-locked (rules baked at provision — no live feed pull at runtime); range-only N/A (defensive); cost $0; validate-in-docker (confirm ruleset compiles + scans a sample).
- **Barrier:** Low. **AWS $:** $0.

#### D5. MSTICpy — reproducible notebook analytics (ES claim corrected)
- **Problem:** investigation is NL-over-MCP only; there is no versionable analytic artefact.
- **Tool + why (corrected):** Microsoft MIT Jupyter toolkit whose real strength here is **offline Velociraptor-collection analysis**, process-tree/timeline viz, IoC extraction and rare-event detection. **It has no first-class Elasticsearch data provider** in the core set (Splunk/Sentinel/Kusto/MDE/local) — so ES analysis is **DIY pandas** over query results pulled through the `make connect` tunnel, not a turnkey provider. Sold on the offline + viz value, not an ES connector.
- **Plug-in:** operator-side only. `make notebook` launches Jupyter pointed at exported Velociraptor collections (`.vr/`) and, optionally, at `localhost:19200` for hand-written ES queries. Ships as shareable huntbooks under `notebooks/`.
- **Constraints:** teardownable (operator-side); egress-locked (offline collection + local ES; optional TI lookups never touch the locked subnet); range-only (analysis); cost $0; validate-in-docker N/A.
- **Barrier:** Low. **AWS $:** $0.

#### D6. elastic/detection-rules — a second, native ES ruleset (barrier corrected → Med–High)
- **Problem:** the range translates Sigma via pySigma; it has no rules authored natively in EQL/ES|QL/KQL.
- **Tool + why:** 1000+ maintained EQL/ES|QL/KQL rules in the exact languages the range's ES speaks, plus a detection-as-code CLI. (The old "includes RTA harness" claim is **moot** — RTA was removed from the repo.)
- **Plug-in:** clone/bake at provision; add `make coverage-elastic` firing EQL via the ES **EQL API** and ES|QL via `_query`, reusing `coverage.py`'s report/Navigator output.
- **Corrected barrier — the mapping spike is the bulk of the work:** rules assume **ECS `logs-*` / `.alerts` streams** with specific field sets. `winlogbeat-*` is close-ish, but **`evtx-attack-samples` is a custom non-ECS index — EQL rules silently match zero there.** So this is **Med–High for a partial result**, not Low–Med: (i) the "load into Kibana Detection Engine" flow needs the Elastic Security app a single-node ES may not run → headless EQL/ES|QL path needs a spike; (ii) an index/field-remap of the corpus to ECS is the real cost.
- **Constraints:** teardownable (content + Python CLI on operator); egress-locked (bake, run offline); range-only (defensive); cost $0. Elastic-2.0 source-available — fine internally.
- **Barrier:** **Med–High (mapping spike).** **AWS $:** $0.

#### D7. OTRF Security-Datasets AWS/CloudTrail subset — $0 cloud content ingest (replaces the draft's Invictus-AWS entry point)
- **Problem:** the range has no cloud detection dimension, and the draft's "Invictus-AWS pre-baked Sigma+CloudTrail corpus" premise **does not hold** — Invictus-AWS is an AWS **acquisition/IR-readiness collector**, not a labelled CloudTrail dataset.
- **Tool + why:** the **OTRF Security-Datasets** repo — **already vendored** by the 06-27 Phase-A ingest — contains **AWS/cloud CloudTrail attack datasets**. Ingesting that subset via the Filebeat `aws` module into a `cloudtrail-*` index and scoring it through the **existing pySigma→ES loop** stands up the cloud detection dimension **with no Stratus, no live account, and $0** — the true cheapest cloud win.
- **Plug-in:** extend the existing `make ingest-datasets` path to map the OTRF AWS CloudTrail records into `cloudtrail-*`; add a cloud Sigma pipeline to `coverage.py` so `make coverage INDICES=cloudtrail-*` scores it. This is a **Phase-D $0 content ingest**, deliberately *not* gated behind `enable_cloud_trail`.
- **Constraints:** teardownable (data + pipeline); egress-locked (data baked/vendored, offline scoring); range-only N/A; cost $0; validate-in-docker N/A.
- **Barrier:** Low. **AWS $:** $0.

#### D8. Velociraptor_LMDA — per-user LM/DA timelines *(verify-gated)*
- **Problem:** the ~25 MCP collectors expose artefacts but no per-user lateral-movement / data-access **narrative**.
- **Tool + why:** two drop-in VQL artefacts normalising Shellbags/Jumplists/LNK/registry/browser-history into per-user timelines. **Verification gate:** confirm the repo exists, is Apache/permissive, and is maintained **before ranking it above a pilot**; if it fails the gate, the same normalisation is authored as first-party VQL (small effort).
- **Plug-in:** load into the Velociraptor server (bootstrap via `install.sh` VR step / `bootstrap.ps1`); expose through the CrowdSentinel MCP alongside existing collectors.
- **Constraints:** teardownable (YAML); egress-locked (intra-VPC VR channel); range-only (pure DFIR); cost $0; validate-in-docker N/A (VQL).
- **Barrier:** Low. **AWS $:** $0.

### Phase E — on-box telemetry uplift (≈$0 marginal AWS)

#### E1. Deception telemetry — OpenCanary (adopt) + Beelzebub (pilot) ⭐ new class; Canarytokens = heavier, off-box
- **Problem:** zero deception telemetry today — the highest-fidelity signal class and a clean ground-truth positive for Sigma.
- **Tools + why (corrected):**
  - **OpenCanary** (adopt) — lightweight Python daemon presenting fake SSH/SMB/RDP/MSSQL/HTTP; emits local JSON the instant lateral movement touches it. Light enough for the default box (§3.0).
  - **Beelzebub** (pilot) — Go SSH/HTTP/TCP decoys with **static offline handlers** (the optional LLM plugin is not required and degrades gracefully). **It logs JSON to file/stdout — just Filebeat it** (drop the draft's RabbitMQ shim; it is over-engineered and inconsistent with how OpenCanary is wired two lines up).
  - **Canarytokens** (pilot, **off-box**) — **self-hosting is not "a DNS spike"**: it is a docker-compose stack (frontend + switchboard + redis) **plus public NS delegation**. On the OOM box that is non-trivial → **host operator-side / off-box** (or behind `range_instance_size`). Additionally, only tokens whose callback resolves **intra-VPC** work under the egress-lock; HTTP/AWS-key tokens that beacon to the internet are blocked. Rate **above Med**; treat as a later spike, not a quick win.
- **Plug-in:** run OpenCanary/Beelzebub on a range host; ship alerts through the **existing Filebeat pipeline** (`filebeat.yml.j2`) into `opencanary-*` / `beelzebub-*`; add a scenario in `scenarios/` whose `expected_detections` is the canary hit → a guaranteed true-positive in the coverage report.
- **Constraints:** teardownable (daemons on the ephemeral box); egress-locked (intra-VPC; pip/Go deps baked); range-only (passive listeners); cost negligible for OpenCanary/Beelzebub; **validate-in-docker** the pip/Go deps before `make up`.
- **Barrier:** Low (OpenCanary/Beelzebub) → **High** (Canarytokens self-hosted, off-box). **AWS $:** $0.

#### E2. AtomicTestHarnesses — ground-truth detection validation (wiring corrected)
- **Problem:** the coverage% cannot distinguish "detection missed" from "attack never fired." `scenarios/schema.json` declares `expected_detections` but nothing confirms execution.
- **Tool + why:** Red Canary's companion to the already-vendored ART — executes technique *variants* and returns structured success/telemetry metadata, so a coverage miss is a provable TP/FN.
- **Correction — not "vendor exactly like ART":** ATH is a **separate PowerShell module** exposing `Invoke-ATH*` functions; it does **not** run through the existing `Invoke-AtomicTest` / `make attack` runner and does **not** inherit its scrub path for free. **New harness wiring is required**: import the module in the range attacker context, drive `Invoke-ATH*` from a new `make attack-groundtruth` (range-only), and **register its fingerprints with `scripts/scrub_attack_telemetry.py`** explicitly. Feed the returned success metadata into scenario `ground_truth`.
- **Constraints:** teardownable (modules run in-place); egress-locked (local execution, ships via existing beats); **range-only EXECUTION — never on the operator**; cost negligible. **Risk:** stale + Windows-heavy subset → **pilot**, don't blanket-adopt.
- **Barrier:** Med. **AWS $:** $0.

#### E3. Empire (BC-SECURITY) — loud, high-Sigma-surface C2 (pulled forward from the draft's Phase G)
- **Problem:** the range has no live C2 whose telemetry a large fraction of public Sigma was authored against.
- **Tool + why:** the **maintained** Empire (BC-SECURITY, continuing the archived original) — PowerShell/WMI stagers, lateral-movement and credential modules that are **far more detectable** than an evasion-focused C2, so it **feeds the coverage loop immediately**. Crucially it needs **no C2 infrastructure beyond intra-VPC PowerShell** on the GPO-Defender-neutered victim → it is a **$0 Phase-E win**, not something to bury behind the exotic-C2 gate.
- **Plug-in:** stage via `provisioning/windows/attack-tools.ps1`; drive via `make attack-c2` (curated, pinned action set — never a bare technique); telemetry lands in `winlogbeat-*`/Sysmon and is scored by `make coverage`; register fingerprints with `scripts/scrub_attack_telemetry.py` so `make attack-cleanup` scrubs the rig.
- **Constraints:** teardownable (software only); egress-locked (Empire server on the SIEM box, agent intra-VPC; deps baked — zero runtime egress); **range-only** live C2; cost negligible (watch RAM per §3.0 — listener is transient).
- **Barrier:** Low–Med. **AWS $:** $0.

#### E4. GHOSTS — higher-fidelity benign baseline (vs pyhuman)
- **Problem:** pyhuman only browses/searches/downloads → shallow FP noise.
- **Tool + why:** CMU-SEI persona/timeline NPCs generating Office/email/PowerShell/cmd/SSH activity — richer noise to tune the detection loop.
- **Plug-in:** clients on the range hosts; the API server is **flagged, not default** (see §3.0 — extra .NET service). **Keep the local-app NPCs; the web-browsing NPCs degrade under the egress-lock** to intra-VPC destinations (same limitation pyhuman already has).
- **Constraints:** teardownable (dies with the EC2); egress-locked (local NPCs offline; web NPCs degrade — never depend on runtime egress); range-only (benign); cost negligible-but-heavier install (.NET) → API server behind `range_instance_size`; **validate-in-docker** the install footprint.
- **Barrier:** Med. **AWS $:** $0.

### Phase F — network beacon *detection* (rides Phase-B Zeek; Low AWS $)

> Contingent on the 06-27 Phase-B Zeek deployment. This is the **analytic** layer over Zeek output — the piece the C2 plan lacks. **All heavy engines below are gated by §3.0** (operator-side or `range_instance_size`).

- **JA4+ (adopt-with-caveat)** — passive Zeek plugin emitting JA4/JA4S/JA4H/JA4SSH/JA4T/JA4X fingerprints → ES. Fingerprints every range beacon (Sliver TLS, dnscat2, Merlin QUIC via JA4T, BeaconatorC2) and the CEF SSH corpus via JA4SSH. Zero standing infra, compiled/baked at provision. **License:** JA4 core = BSD-3; the JA4+ set = FoxIO License 1.1 — fine for an internal/academic lab, blocker only if ever commercialised.
- **RITA v5 (adopt; footprint-gated)** — statistical C2/DNS-tunnel scoring over local Zeek TSV/JSON. **v5 is not a single binary — it needs Docker Engine + Compose and runs ClickHouse as a container** → pre-stage the ClickHouse image via S3/bake (like ART), and **run it operator-side or behind `range_instance_size`** (§3.0). Runtime ingest fully offline; TI-feed lookup optional/disable-able.
- **Suricata + ET-Open (adopt — net-new signature layer)** — Phase F was all behavioural/fingerprint with **no signature IDS**. Suricata with the ET-Open ruleset runs **fully offline over the same Zeek-tapped pcap**, complementary and cheap, and is in neither plan. Rules baked at provision (no live rule pull). Writes `suricata-*` via Filebeat.
- **SLIPS (pilot)** — ML/behavioural per-host scoring — but **4 GB+ RAM + Redis** → operator-side or `range_instance_size` only; its 40+ TI feeds **must run offline** from baked files. **Pilot.**
- **Plug-in:** all write into `zeek-*`/`ja4-*`/`rita-*`/`suricata-*` ES indices via Filebeat; add `make hunt-beacons` to run RITA + surface top-scored beacons to the MCP loop.
- **Constraints:** all passive analysers (range-only N/A); egress-locked (offline; images/plugins/rules baked); teardownable (die with the box); **validate-in-docker** the ClickHouse/SLIPS/Suricata footprint locally first.
- **Barrier:** Med. **AWS $:** Low (watch RAM — §3.0).

### Phase G — C2 telemetry diversity (rides Phase-C live-C2 gate; Low AWS $)

> Empire moved to **Phase E** (the cheap loud win). What remains here is genuinely exotic surface. All **range-only** live C2 (server on the SIEM box, agent on the neutered victim), enforced exactly like ART/PurpleSharp, all scrubbed via `scripts/scrub_attack_telemetry.py`.

- **Merlin (pilot — QUIC channel)** — HTTP/3-over-QUIC (UDP/443), a transport **neither Sliver (mTLS/HTTP/DNS) nor dnscat2 (DNS) covers**; pairs directly with JA4T. Quiescent → justify with a short QUIC spike.
- **NimPlant / BOAZ (pilot — on-host novelty)** — NimPlant: uncommon-language (Nim) implant artefacts vs Go/.NET (needs a Nim toolchain baked at provision). **BOAZ** (operator's own repo): evasive-loader telemetry exercising the olafhartong Sysmon config — **but Defender is GPO-neutered here, so its EDR-evasion value is halved**, and its **from-source LLVM build is exactly the heavy no-egress provisioning step `CLAUDE.md` warns has burned cloud cycles** → **validate the build in `docker` first**, treat as a spike.
- **BeaconatorC2 (pilot — VERIFY-GATED, do not adopt blind):** "Beaconator" is best known as a **Cobalt Strike Aggressor shellcode-generator** requiring a **licensed Cobalt Strike not in the range** (a hard constraint problem). **Before any work, confirm "BeaconatorC2" is a standalone framework with no Cobalt Strike dependency**; if it is not, it is rejected. If confirmed standalone, its "beacon zoo" is on-mission for detection engineering — but only then.
- **Plug-in:** stage via `attack-tools.ps1`; drive via `make attack-c2` (curated, pinned); telemetry lands in `winlogbeat-*`/Zeek and is scored by `make coverage`.
- **Constraints:** teardownable (software only); egress-locked (intra-VPC beacons; deps baked — zero runtime egress); **range-only** live C2; cost negligible.
- **Barrier:** Med–High (provisioning spike to bake deps + deliver a stager). **AWS $:** Low.

### Phase H — cloud detection loop (rides Phase-B Stratus/CloudTrail; Low AWS $)

> The **$0 pre-baked entry point (OTRF CloudTrail corpus) is in Phase D**. This phase is the **live analysis / labelling / hunt** half over the ephemeral account. All cloud-plane tools run **operator-side** (the egress-locked subnet cannot reach `*.amazonaws.com`), consistent with the Stratus model.

- **Suzaku (adopt) ⭐** — "Hayabusa-for-cloud": offline Rust CLI applying **Sigma to CloudTrail JSON** → timeline/scorecard; same Yamato lineage + AGPL-3.0 already vendored; mirrors the proven offline-Sigma-scorecard pattern. Add `make coverage-cloud`. Runs against the OTRF corpus (D7) immediately, or Stratus/Grimoire output.
- **Grimoire (pilot)** — wraps Stratus, injects a per-detonation UUID user-agent and auto-collects **only that attack's** CloudTrail via the free `LookupEvents` history (**no standing trail/S3 bucket**), yielding ground-truth-labelled datasets. **Cleanup caveat:** Stratus can leave resources on Ctrl-C → a `make destroy`-time sweep must confirm `stratus cleanup`.
- **CloudGrappler (pilot)** — reads CloudTrail objects **straight from S3 via the VPC gateway endpoint** (its README recommends exactly this — a perfect fit for the range's only egress path) and hunts curated actor TTPs (LUCR-3/Scattered Spider). Different lens from Suzaku's Sigma.
- **CloudFox / Pacu (pilot)** — bulk Discovery/enumeration telemetry (CloudFox) and mutating privesc/backdoor telemetry (Pacu) — behind a **strict safe-module allowlist** (exclude anti-forensics modules that would tamper with the CloudTrail being ingested; several modules create resources needing explicit cleanup).
- ~~Invictus-AWS~~ — **removed as the entry point** (mis-attributed: it is an AWS IR/acquisition **collector**, not a Sigma+CloudTrail corpus). See Deferred; the $0 corpus role is filled by OTRF (D7).
- **Constraints:** teardownable (analysers, no standing infra; **verify Stratus/Pacu cleanup at `make destroy`**); egress-locked (operator-side, or S3-via-gateway for CloudGrappler — never from the victim subnet); range-only (cloud-plane); cost near-$0 (first trail's management events free).
- **Barrier:** Med. **AWS $:** Low.

### Phase I — AD attack-surface & analysis annex (rides Phase-C `enable_ad`; Med AWS $)

> All hard-gated on the not-yet-built minimal-AD (single DC + BadBlood). **NetExec moves here** (it is largely inert without a domain).

- **vulnerable-AD (pilot, first)** — single on-DC PowerShell script seeding **exploitable** misconfigs (Kerberoastable SPNs, AS-REP-roastable users, DCSync rights, dangerous ACLs). **BadBlood populates; vulnerable-AD makes it attackable** — the cheapest way to give the DC a real purple surface. Intra-VPC, teardownable.
- **NetExec (nxc) — moved from Phase E** — the maintained CrackMapExec successor. Its crown jewels (Kerberoast, PtH across hosts, DCSync, spray) **need a domain**; against a standalone Win2022 you get only local-SMB enum + local-account spray, so it belongs **behind `enable_ad`**, scored against the extensive existing SigmaHQ NetExec/CME coverage. Stage via `attack-tools.ps1`; drive via `make attack-windows` (pinned); register fingerprints with `scrub_attack_telemetry.py`.
- **PowerHuntShares (defer→early)** — SMB share-ACL hunting + T1135 telemetry; **lightest-gated** (needs only domain+SMB). NetSPI custom license — fine internally.
- **BloodHound CE + Rubeus + AD Miner (defer)** — attack-path graphs (Neo4j+Postgres → **operator-side or `range_instance_size`**, §3.0), Kerberos-abuse telemetry (4769/4768), a static-HTML AD-weakness scorecard. AD Miner double-gated (needs a *populated* BloodHound).
- **ADCS sub-gate: Certipy + Locksmith (defer)** — offensive ADCS (ESC1-16) + blue counterpart. **Double-gated:** needs an **AD CS role + vulnerable templates** the minimal single-DC plan does **not** include — net-new provisioning beyond Phase C.
- **Constraints:** teardownable (die with the DC/box); egress-locked (baked, intra-VPC LDAP/SMB); range-only for offensive tools (Rubeus/Certipy/NetExec via `make attack`, never operator); cost = standing Neo4j/Postgres tax → operator-side or `range_instance_size`.
- **Barrier:** High. **AWS $:** Med (only when `enable_ad` on — lean range stays default).

---

## 4. Sequenced roadmap (each phase independently shippable & fully teardown-able)

**Phase D — operator-side DFIR & content (~$0, no new AWS infra).**
Ship Chainsaw+RegRipper+VQL (`make hunt-artifacts`), the **Linux Sigma pipeline over `sysmon-linux`**, Volatility3 (`make forensics-mem`), YARA-at-scale (`make hunt-yara`), MSTICpy (`make notebook`), elastic/detection-rules (`make coverage-elastic`), the OTRF CloudTrail corpus ingest, Velociraptor_LMDA (verify-gated).
**DoD:** `make hunt-artifacts` produces an MFT/Shimcache timeline **and** a RegRipper Amcache/registry timeline from one Velociraptor collection; `make coverage INDICES=sysmon-linux-*` scores Linux with **real (not false) misses**; `make forensics-mem` yields a Volatility3 process/malfind report from a Velociraptor RAM image; `make coverage-elastic` fires ≥1 native EQL rule against `winlogbeat-*` (corpus remap tracked as a known Med–High spike) and emits a Navigator layer; OTRF CloudTrail data scored by pySigma; `make destroy` + `make cost-check` show **zero** billable residue.

**Phase E — on-box telemetry uplift (~$0 marginal).**
OpenCanary + Beelzebub (Filebeat-only) deception; **Empire** (loud C2, $0); AtomicTestHarnesses with **new harness wiring + scrub registration**; GHOSTS pilot (clients default, API server flagged). Canarytokens self-hosted deferred to an off-box spike.
**DoD:** a deception scenario in `scenarios/` yields a guaranteed true-positive in the coverage report; Empire telemetry scored by `make coverage` and scrubbed by `make attack-cleanup`; ATH success-metadata feeds `ground_truth`; **every provisioning step validated in `docker run ubuntu:22.04` before `make up`**; per-host RAM stays within §3.0 budget; `make destroy`+`cost-check` clean.

**Phase F — network beacon detection (opt-in `enable_zeek`; Low $).**
JA4+ + RITA v5 (ClickHouse operator-side/flagged) + **Suricata/ET-Open (signatures)** + SLIPS pilot, over Phase-B Zeek.
**DoD:** a known intra-VPC beacon is **fingerprinted by JA4, flagged by RITA, and matched-or-cleanly-missed by Suricata** in ES; heavy engines stay operator-side or within a flagged instance; teardown clean.

**Phase G — C2 diversity (behind the Phase-C live-C2 gate; Low $).**
Merlin (QUIC), NimPlant/BOAZ, BeaconatorC2 **only if confirmed standalone** — all pinned spikes.
**DoD:** each confirmed C2's telemetry lands in `winlogbeat-*`/Zeek, is scored by `make coverage`, is range-only, and is fully scrubbed; heavy from-source builds validated in `docker` first; teardown clean.

**Phase H — cloud detection loop (behind `enable_cloud_trail`; Low $).**
Suzaku (`make coverage-cloud`) over the D7 corpus first, then Grimoire labelling, CloudGrappler/CloudFox/Pacu (safe-module allowlist).
**DoD:** CloudTrail scored by Sigma via Suzaku; a Grimoire-labelled per-technique dataset ingested into `cloudtrail-*`; **Stratus/Pacu cleanup verified at `make destroy`**; `cost-check` shows no orphaned trail/bucket/resource.

**Phase I — AD annex (behind `enable_ad`; Med $, opt-in).**
vulnerable-AD → NetExec + PowerHuntShares → BloodHound CE/Rubeus/AD Miner → (ADCS sub-gate) Certipy+Locksmith.
**DoD:** a seeded exploitable path is exploited range-side and detected in the coverage loop; graph services run operator-side or behind `range_instance_size`; `make destroy` leaves zero AD/graph residue.

---

## 5. Rejected / deferred (one-line reason each)

**Rejected — breaks an architecture or hard constraint:**

- **LAUREL** — requires the OS `auditd` daemon that `install.sh` **deliberately disables** (single-consumer kernel netlink already owned by Auditbeat) → a rip-and-replace, not a complement; and it would be a **third** Linux process sensor alongside Sysmon-for-Linux (eBPF). The coverage gap is closed instead by **D2's pySigma pipeline over `sysmon-linux`** — no new sensor, no architecture change.
- **Invictus-AWS** — mis-attributed in the draft: it is an AWS **acquisition/IR-readiness collector**, **not** a "Sigma-AWS ruleset + CloudTrail dataset." Its claimed $0-corpus role is filled correctly by the **OTRF Security-Datasets CloudTrail subset (D7)**.
- **Leonidas** — standing **Lambda + API Gateway outside terraform** → violates zero-billing-on-destroy; superseded by Stratus.
- **Malcolm (CISA)** — **16 GB+ RAM**, duplicates ES + planned Zeek; would OOM the box.
- **Nemesis (SpecterOps)** — heavy **Dapr + Postgres + queue + microservices**; collides with the 8 GB-OOM history; also enriches loot rather than generating telemetry.
- **Galah** — **hard-requires an LLM provider with no offline mode**; cloud LLMs blocked by egress-lock, local Ollama fights the box; redundant with offline-capable Beelzebub.
- **Halberd (Vectra)** — needs live cloud-API **+ Anthropic-key egress** + multi-cloud tenants; overlaps Stratus for the AWS subset.
- **Mythic** — a dozen+ Docker images + memory-hungry microservices; the single-binary Sliver + loud Empire fill the live-C2 slots far more cheaply.
- **BeaconatorC2** *(conditional)* — **rejected if it turns out to be the Cobalt Strike Aggressor script** (requires a licensed Cobalt Strike not in the range); admissible only if verified a standalone framework (Phase G gate).

**Deferred — real but low net-new here, or gated on unbuilt prerequisites:**

- **Timesketch + LogonTracer** *(Appendix)* — Timesketch stands up its own OpenSearch+PG+Redis+nginx (hard RAM conflict → operator-side only); LogonTracer needs Neo4j + a non-standard JPCERT `NOASSERTION` license → operator-side pilot over exported EVTX.
- **Garuda** *(Appendix)* — interactive Sysmon pivoting **overlaps** the NL-over-MCP loop + Hayabusa + Chainsaw for marginal new modality; young/single-maintainer/unverified → pilot only.
- **Kunai** *(Appendix)* — eBPF sensor that **substantially overlaps the existing Sysmon-for-Linux**; an A/B spike, not a new data domain.
- **Empire's exotic cousins** covered in Phase G; **Tempest / TheAllCommander / Messenger** — overlap Sliver/dnscat2, stale, or thin on a 2-host topology.
- **Attack Flow (CTID)** — adds zero telemetry; duplicates the Navigator layer `make coverage` emits.
- **Kestrel** — dormant, heavy STIX-shifter integration for marginal uplift over NL-MCP hunting.
- **PurpleOps** — standing Flask+Mongo UI for a workflow the single-operator NL range mostly automates.
- **FalconHound** — gated on Phase-C AD + a standing Neo4j; its ES connector is early-stage.
- **PMapper / Adalanche / ADeleg** — AD-gated analysis; ADeleg additionally has **no LICENSE file** (all-rights-reserved — cannot be vendored).
- **BloodHound CE / AD Miner / Certipy / Locksmith / Rubeus / vulnerable-AD / PowerHuntShares / NetExec** — valuable but **hard-gated on the unbuilt Phase-C `enable_ad`** (Certipy/Locksmith double-gated on an ADCS role not in the minimal-DC plan); scheduled into the **Phase-I annex** above.

---

## Appendix — demoted pilots (do not dilute the top items)

These are deliberately **not** in the numbered priority table; revisit only after the Phase-D/E core lands.

- **Timesketch (operator-side) + LogonTracer** — collaborative Plaso super-timeline / logon-graph anomaly scoring; both heavy (own datastores) and license-flagged → operator-side pilots over exported EVTX, never on the SIEM box.
- **Garuda** — interactive PowerShell Sysmon console; overlaps existing hunting modalities; verify existence/license/maintenance before any effort.
- **Kunai** — eBPF sensor A/B vs the incumbent Sysmon-for-Linux; keep any MISP/YARA feeds baked/offline; adopt only if it beats Sysmon-for-Linux on field fidelity for the Linux Sigma pipeline (D2).

---

## 5b. The prerequisite that makes all of §6 usable — APT-emulation profiles

> **New (2026-07-18), additive.** Full design: [`2026-07-18-apt-profile-emulation-design.md`](2026-07-18-apt-profile-emulation-design.md).

**The problem with §6 on its own.** Every tool in the matrix below is a telemetry / IOC / attack generator. Firing them all — as `make attack` does today with the whole 27-technique Linux chain + 20-technique Windows chain in ~2 minutes — produces a **firehose no real intrusion resembles**: index bloat, dozens of unrelated techniques, no dwell, no narrative, nothing to attribute. Adding more generators (Empire, NetExec, Merlin, the cloud/AD tools) makes the noise *worse*, not the range *better*.

**The fix (strictly additive — default `make attack` is byte-for-byte unchanged).** A one-flag **APT profile selector** turns the generators into *one attributable adversary at a time*:

```bash
make attack APT=apt41            # fire ONLY APT41's registry-valid techniques, in kill-chain order
make attack-windows APT=fin7     # one adversary's Windows leg
make attack                      # no APT -> current full chain, unchanged
make attack-campaign APT=apt41 DWELL=1   # cross-host, phase-ordered, staged across a realistic timeline
```

Each `scenarios/apt/<slug>.yml` becomes **one source of truth** that drives *both* execution (which pinned atomics run, via which tool, in what order) *and* `make coverage` scoring — so a run reads as "APT41's espionage campaign," not "the lab test rig." A `DWELL=1` mode reuses the existing seeded-rebase timestamp machinery (`ingest_security_datasets.py`) to spread the burst across each group's real tempo (APT29 slow ~21–30 d; Wizard Spider ransomware 1–5 d; Sandworm single-shot) — **"quiet foothold three weeks ago → escalation last week → hands-on-keyboard burst now."**

**How this gates §6.** The matrix's `[ATK]` attack tools (Empire, NetExec, Merlin, NimPlant, PurpleSharp, Sliver, cloud, AD) are **routed per-technique by these profiles**, so they only ever fire as part of a coherent adversary — never all at once. Read §6 as *the menu of generators*; read the APT-profile design as *the discipline that decides which fire, when, and with what timestamps.* Ship the profile selector (its P1–P2) **before** wiring the loud new generators, or they amplify the exact noise problem they were meant to enrich.

**APT catalog (8 profiles researched, CTID + ATT&CK-grounded):** `apt29` (espionage, slow), `fin6` (financial, moderate) — both run **today** on the default box; `fin7`/`apt3`/`apt10` (Windows starters, after the P2 selector); `apt41` (dual espionage+financial, cross-platform — the headline); `wizard-spider` (ransomware, days); `sandworm` (destructive — honestly emulates **discovery + persistence only**, the wiper finale stays DENY-listed and never runs). See the design doc's §2 for the full catalog with per-profile "runs now / needs P3 atoms / gated / hard gap" columns.

---

## 6. Recommendation matrix — what each tool adds, who it helps, and the risks

How to read the **Adds** column (a tool can carry several):

- **`[TEL]` +Telemetry** — a brand-new data source / ES index the SIEM does not have today.
- **`[FID]` +Fidelity** — a higher-quality or *ground-truth* version of a signal it already has.
- **`[IOC]` +Detection/IOCs** — new detection content: rules, fingerprints, YARA, beacon-scoring.
- **`[MCP]` +CrowdSentinel-MCP feature** — a new collector / tool / index / pivot the threat hunter reaches through the natural-language MCP loop.
- **`[ATK]` +Attack telemetry** — an adversary tool that *generates* new telemetry to hunt (range-only execution).

Phase tag in the Tool cell maps to §4 (`D` = operator-side $0 now → `I` = AD annex).

### 6.1 Tier 1 — Adopt (clear wins, mostly $0, low barrier)

| Tool (phase) | What it achieves | Adds | Threat-hunter / user benefit | Key risk |
|---|---|---|---|---|
| **Chainsaw** +RegRipper+VQL (D) | Parses **MFT / Shimcache / SRUM** (RegRipper adds **Amcache / registry / Shellbags**) from the loot Velociraptor already collects → execution + filesystem timelines | `[MCP][FID][IOC]` | A "what executed, and when" timeline per host without hand-parsing hives; bundled-Sigma hits over EVTX. New `make hunt-artifacts` pivot surface feeds the MCP investigation | Chainsaw *alone* does **not** cover Amcache/registry/Shellbags — must pair RegRipper + VQL or the headline over-claims. GPL-3 (fine internally) |
| **OpenCanary** (E) | Fake SSH/SMB/RDP/MSSQL/HTTP services that emit a near-zero-FP alert the instant the kill-chain touches them | `[TEL][FID][MCP]` | The **highest-fidelity signal class the range has zero of today** + a guaranteed true-positive to validate Sigma/coverage. New `opencanary-*` index queryable via MCP | Only fires if an attack path actually touches the decoy (placement matters); bake pip deps at provision |
| **JA4+** (F) | Passive **TLS/HTTP/SSH/TCP/cert fingerprints** on Zeek-tapped traffic → ES | `[TEL][IOC][FID]` | Hunt C2 by fingerprint even over encrypted traffic — fingerprints every range beacon (Sliver, dnscat2, Merlin via JA4T) and the CEF-SSH corpus (JA4SSH), independent of IP/port | Rides the not-yet-built Phase-B **Zeek**. JA4-core license = **FoxIO 1.1 (non-commercial)** — OK for an internal/academic lab, a blocker only if ever commercialised (JA4S/H/X/SSH are BSD-3) |
| **RITA v5** (F) | **Statistical** C2-beacon + DNS-tunnel scoring (jitter / interval / long-connection) over Zeek logs | `[IOC][MCP]` | Catches jittered/low-and-slow beacons that signatures miss; `make hunt-beacons` surfaces top-scored beacons into the loop — the detection half the C2 program lacks | v5 is **not a single binary** — needs Docker + a ClickHouse container (~1–2 GB) → operator-side or behind `range_instance_size` (RAM budget §3.0). Rides Zeek |
| **Suzaku** (H) | **Sigma-over-CloudTrail** timeline + coverage scorecard ("Hayabusa-for-cloud") | `[IOC][MCP]` | Extends the range's already-trusted offline-Sigma-scorecard pattern to the **cloud control plane**; new `make coverage-cloud` | Needs CloudTrail input (the **$0 OTRF corpus, D7** provides it with no live account). AGPL-3 |
| **MSTICpy** (D) | Off-box Jupyter huntbooks: offline **Velociraptor-collection** analysis, process-tree / timeline **viz**, IOC extraction, rare-event detection | `[FID][MCP-adjacent]` | Repeatable, versionable, shareable analytics + visual pivots over the range's two core sources (VR + ES) — complements NL-over-MCP; strong demo/teaching value | **No first-class Elasticsearch provider** — ES analysis is DIY pandas over the tunnel. Operator-side only |
| **Velociraptor_LMDA** (D) | VQL artefacts normalising **Shellbags / Jumplists / LNK / registry / browser-history** into per-user Lateral-Movement / Data-Access timelines | `[MCP][FID]` | **Directly adds new MCP collectors** → the hunter can ask, in natural language, "show this user's lateral-movement and data-access story" and get a normalised narrative | Single-drop repo, only *moderate* maintenance → **verify before ranking above pilot**; if it fails the gate, author the same normalisation as first-party VQL |
| **Volatility3** (D) | Offline **memory forensics** (process trees, injection/malfind, network artefacts) over VR-acquired RAM images | `[MCP][FID]` | The **highest-value DFIR class, absent from both plans** — evidence no event log or on-disk artefact exposes; `make forensics-mem` feeds findings to the loop | Needs a VR memory acquisition + **baked symbol packs** (no runtime fetch on the locked subnet). Operator-side |
| **YARA-Forge / Signature-Base** +VR YARA (D) | Curated, quality-tiered **YARA** run over VR loot + the 278-file EVTX corpus, via the YARA engine Velociraptor already ships | `[IOC][MCP]` | Signature IDs on collected files/memory; a new VR YARA collector (`Custom.Yara.Loot`) / `make hunt-yara` in the MCP loop | Rules **baked at provision** (no live feed pull under egress-lock); false-positive tuning on broad packs |
| **Empire** (E) | Loud PowerShell/WMI C2 — Mimikatz, PowerView, BloodHound ingestor, lateral-movement/persistence modules → dense Windows post-ex telemetry | `[ATK][IOC]` | Chained, **interactive** post-ex telemetry that single-shot ART/PurpleSharp cannot give, and the exact traffic a **huge fraction of public Sigma** was written against — immediately feeds `make coverage` | **Dual-use live C2** → range-only execution (never the operator), transient listener RAM, and it needs new `make attack-c2` wiring + fingerprint registration in `scrub_attack_telemetry.py` so cleanup scrubs the rig |

### 6.2 Tier 2 — Pilot (real value, but spike/gate first)

| Tool (phase) | What it achieves | Adds | Threat-hunter / user benefit | Key risk |
|---|---|---|---|---|
| **Beelzebub** (E) | Go SSH/HTTP/TCP decoys with static offline handlers → JSON deception events | `[TEL][MCP]` | Second deception source (`beelzebub-*`); just Filebeat it (no RabbitMQ) | Overlaps OpenCanary; skip the LLM-honeypot plugin (needs egress/RAM) |
| **AtomicTestHarnesses** (E) | Structured **"did the technique actually fire"** success/telemetry metadata per variant | `[FID]` | Turns a coverage miss into a **provable TP/FN** instead of "did the atomic exit 0" — the ground truth `scenarios/schema.json` declares but never confirms | Separate PowerShell module → **new harness wiring + scrub registration**; ~15 mo stale; Windows-heavy |
| **elastic/detection-rules** (D) | 1,000+ native **EQL/ES\|QL/KQL** rules + an ES\|QL hunting-query library + a validation CLI | `[IOC]` | A second, high-quality ruleset in the range's **own** query languages, complementing pySigma-translated Sigma | **Med–High mapping spike**: `evtx-attack-samples` is a non-ECS index EQL silently matches **zero** against; the Kibana Detection Engine flow needs the Security app a single-node ES may not run |
| **Merlin** (G) | **HTTP/3-over-QUIC (UDP/443)** C2 beaconing | `[ATK]` | A transport neither Sliver (mTLS/HTTP/DNS) nor dnscat2 (DNS) covers; pairs directly with JA4T for a net-new detection surface | ~15 mo quiescent; needs a QUIC spike; rides the Phase-C live-C2 gate |
| **NimPlant** (G) | Nim-compiled implant → uncommon-language on-host artefacts | `[ATK]` | Detection-engineering diversity: spot less-signatured first-stage beacons vs the Go/.NET norm | Needs a Nim toolchain baked at provision; rides live-C2 gate |
| **BOAZ** (G) | Evasive-loader / threadless-injection / obfuscated-shellcode telemetry | `[ATK]` | Exercises the olafhartong Sysmon config's process-injection rules | **Defender is GPO-neutered → the EDR-evasion value is halved**; from-source LLVM build is exactly the heavy no-egress provisioning footgun — validate in docker first; stale |
| **BeaconatorC2** (G) | A **catalog of interchangeable evasive beacons** (a "beacon zoo") behind one listener | `[ATK][IOC]` | Iterate Sigma/JA4/Hayabusa detections against many payload/evasion styles — on-mission for a detection range | **Verify-gated: confirm it is standalone and NOT the Cobalt Strike Aggressor script** (which needs a licensed CS not in the range) before any work, else reject |
| **GHOSTS** (E) | Persona/timeline NPCs generating Office / email / PowerShell / cmd / SSH activity | `[FID]` | A **richer benign baseline than pyhuman** → more realistic noise to tune detections and shrink false-positive blind spots | Standing .NET **API server** (RAM → behind `range_instance_size`); web-browsing NPCs degrade under egress-lock (keep the local-app NPCs) |
| **Suricata + ET-Open** (F) | Signature IDS over the same Zeek-tapped pcap | `[IOC][TEL]` | Adds the **signature-IDS layer** Phase F otherwise lacks (all behavioural/statistical) → `suricata-*` | Rides Zeek; rules **baked** (no live rule pull); modest RAM |
| **SLIPS** (F) | ML / behavioural per-host threat scoring over Zeek/Suricata flows | `[IOC]` | An anomaly/ML detection class distinct from Sigma signatures and RITA statistics | **4 GB+ RAM + Redis** → operator-side/flagged only; 40+ TI feeds must run **offline** from baked files |
| **Grimoire** (H) | Injects a per-detonation UUID and auto-collects **only that attack's** CloudTrail via `LookupEvents` (no standing trail) | `[FID][MCP-adjacent]` | Produces **ground-truth-labelled** per-technique cloud datasets that Suzaku/CloudGrappler then score | Rides Stratus; **Stratus can leak resources on Ctrl-C → a `make destroy` sweep must confirm `stratus cleanup`** |
| **CloudGrappler** (H) | Reads CloudTrail objects **straight from S3 via the VPC gateway endpoint** and hunts curated actor TTPs (LUCR-3 / Scattered Spider) | `[IOC]` | A threat-actor-TTP lens distinct from Suzaku's Sigma; proves the S3-gateway read path fits the egress model perfectly | Overlaps Suzaku on "CloudTrail detection"; needs a trail+bucket (teardownable if terraform-managed) |
| **CloudFox** (H) | Assumed-breach AWS enumeration → a burst of Discovery/recon CloudTrail | `[ATK]` | Detect attacker **situational awareness** in CloudTrail — distinct from Stratus's specific-technique telemetry | Needs AWS API reach → **operator-side with the range's ephemeral creds**; rides cloud |
| **Pacu** (H) | Mutating control-plane attack telemetry: IAM privesc chains, user backdooring, exfil, anti-forensics | `[ATK]` | Richer, interactive cloud-attack telemetry beyond Stratus atomics | **Some modules CREATE resources** → strict safe-module allowlist + cleanup; **exclude anti-forensics modules** (they tamper with the CloudTrail you're ingesting) |
| **NetExec (nxc)** (I) | CrackMapExec successor: spray / PtH / Kerberoast / AS-REP / DCSync / share-hunt / BloodHound collection | `[ATK][IOC]` | Authentic lateral-movement + credential-access tradecraft ART/PurpleSharp only partially emulate, with extensive existing SigmaHQ coverage to score against | Its crown jewels **need a domain** → largely inert until the Phase-C `enable_ad` DC exists; range-only execution |
| **vulnerable-AD** (I) | Single on-DC script seeding **exploitable** misconfigs (Kerberoastable SPNs, AS-REP users, DCSync rights, dangerous ACLs) | `[ATK]` | Turns the planned BadBlood-*populated* DC into an *attackable* one — the cheapest real AD purple surface | ~2 yr stale; gated on `enable_ad` |
| *(content, not a tool)* **OTRF CloudTrail subset** (D) | Ingest the already-vendored OTRF AWS CloudTrail attack data into `cloudtrail-*` | `[TEL]` | Stands up the **cloud detection dimension for $0 — no Stratus, no live account** — scored through the existing pySigma→ES loop | Field-mapping vs the index template must be validated |

### 6.3 What actually changes in the CrowdSentinel MCP loop (for the hunter)

These are the recommendations that put a **new capability in the hunter's hands via the MCP server**, not just more raw logs:

1. **New forensic-timeline pivots** — Chainsaw (`make hunt-artifacts`) and Volatility3 (`make forensics-mem`) drop pre-computed execution/filesystem/memory timelines beside `.coverage-report*` that the MCP investigation reads as ready-made pivot surfaces.
2. **New Velociraptor collectors → new MCP tools** — Velociraptor_LMDA and the YARA VQL artefact load into the VR server the range already runs, so they appear as **new NL-queryable collectors** alongside the existing ~25 (e.g. "per-user lateral-movement timeline", "YARA-scan this host's loot").
3. **New queryable indices** — `opencanary-*` / `beelzebub-*` (deception), `cloudtrail-*` (cloud), `ja4-*` / `rita-*` / `suricata-*` (network) all become indices the MCP hunts over, each with a scenario whose `expected_detections` makes the hit show up as a scored true-positive.
4. **New coverage scorecards** — `make coverage-cloud` (Suzaku), `make coverage-elastic` (native EQL/ES\|QL), and the Linux `sysmon-linux` pipeline (D2) extend the existing `make coverage` number the loop already reports.
5. **Ground truth** — AtomicTestHarnesses feeds `scenarios/schema.json:ground_truth`, so the MCP/coverage report can finally distinguish "detection missed" from "attack never fired".
6. **Reproducible off-box analytics** — MSTICpy huntbooks give the operator a versionable, visual complement to the ephemeral NL session.

### 6.4 Cross-cutting risks & guardrails (apply to every item above)

- **RAM is the hard ceiling** — the 8 GB SIEM box already OOMs under load. ClickHouse (RITA), Redis (SLIPS), the GHOSTS API server, and any Neo4j/Postgres go **operator-side or behind `range_instance_size`**, never silently co-resident (§3.0).
- **Egress-lock** — every tool must be baked at provision, run intra-VPC, or read S3 via the gateway endpoint. YARA/Suricata/SLIPS rule & TI feeds are **baked, never live-pulled**; symbol packs (Volatility3) and toolchains (Merlin/NimPlant/BOAZ) are staged at build time.
- **Dual-use execution** — Empire, NetExec, Merlin, NimPlant, BOAZ, BeaconatorC2, Pacu/CloudFox are attack tools: **range-only execution**, pinned/curated actions only (never a bare technique), and every on-host one must register fingerprints with `scripts/scrub_attack_telemetry.py` so `make attack-cleanup` scrubs the rig.
- **Teardown discipline** — cloud tools (Grimoire/Pacu/Stratus) can leak billable resources on interruption → a `make destroy`-time `stratus cleanup` / allowlist sweep is mandatory; `make cost-check` must show zero residue.
- **Maintenance/licence flags** — AtomicTestHarnesses / vulnerable-AD / BOAZ are stale (pilot, don't blanket-adopt); Velociraptor_LMDA / CloudGrappler are single-drop/moderate (verify first); JA4-core (FoxIO 1.1) and GHOSTS/LogonTracer (non-standard licences) are fine for an internal lab but must be vetted before any redistribution.
- **Validate-in-docker first** — per `CLAUDE.md`, every new provisioning step (pip/Go/Nim/LLVM builds, Suricata/ClickHouse footprint) is dry-run in `docker run ubuntu:22.04` before any `make up`.
