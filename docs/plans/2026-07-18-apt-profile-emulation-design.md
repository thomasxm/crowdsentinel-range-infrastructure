# CrowdSentinel Range — APT-Emulation Profile Selector (`make attack APT=<name>`) + Per-APT Dwell Timing

> **Date:** 2026-07-18 · **Status:** Design proposal (supersedes DRAFT after adversarial review) · **Scope:** `crowdsentinel-range` — add per-APT profile selection + optional campaign dwell timing to the existing kill-chain, changing nothing about the default `make attack`.
> **Grounded-in:** `provisioning/linux/attack/generate-killchain.py`, `provisioning/windows/attack/generate-killchain-windows.py`, `provisioning/linux/attack/run-killchain.sh`, `provisioning/windows/attack-tools.ps1`, `scripts/range.sh`, `scripts/coverage.sh`, `scripts/scrub_attack_telemetry.py`, `scripts/ingest_security_datasets.py`, `scenarios/schema.json`, `scenarios/apt/apt29-linux-stealth-persistence.yml`, `scenarios/apt/fin6-linux-discovery-to-exfil.yml`.

# APT-Emulation Profile Selector for `make attack` + Per-APT Dwell Timing

## The problem, plainly

`make attack` fires the **whole** Linux ART chain (`provisioning/linux/attack/generate-killchain.py:25`, 27 techniques) and `make attack-windows` fires the **whole** Windows ART chain + PurpleSharp (`provisioning/windows/attack/generate-killchain-windows.py:36`, 20 techniques). Every IoC generator goes off inside ~2 minutes, in a fixed order that belongs to no real adversary. A fresh investigation reads it as a lab firehose: dozens of unrelated techniques, no dwell, no narrative, nothing to attribute.

The fix is a selector — one flag — that reuses the seams already in the repo rather than building a new subsystem:

```bash
make attack APT=apt41            # fire ONLY apt41's registry-valid techniques, in profile order
make attack-windows APT=fin7
make attack                      # no APT -> current full chain, byte-for-byte unchanged
make attack-campaign APT=apt41   # cross-host, phase-ordered (Linux + Windows), shared T0
make attack-campaign APT=apt41 DWELL=1   # + stage the burst across a realistic campaign timeline
```

The profile becomes **one source of truth** that drives *both* execution (which pinned atomics run, in what order, via which tool) *and* scoring (`make coverage` already reads the same `.runs` manifest + scenario file). Nothing here invents a new atomic, a new execution path, or a new standing artifact.

---

## 1. Overview + concrete UX

Plain English: `APT=<slug>` filters the existing chain down to one adversary's techniques and reorders them; with no `APT` the behaviour is exactly as today.

### What the operator runs

| Command | Effect | Real seam |
|---|---|---|
| `make attack` | **Unchanged.** Runs the full Linux `killchain.generated.sh` exactly as today. | `Makefile` → `scripts/range.sh:424` (`cmd_attack`) |
| `make attack APT=<slug>` | Filters the Linux kill-chain to `<slug>`'s **registry-valid** technique set, in profile order, with the profile's per-step tests + overrides. | new `--profile` on `generate-killchain.py`, `KC_GENERATED` on `run-killchain.sh:20` |
| `make attack-windows APT=<slug>` | Same for the Windows chain (ART + PurpleSharp steps of the profile). | new `--profile` on `generate-killchain-windows.py`, `attack-tools.ps1` |
| `make attack-campaign APT=<slug>` | Operator-side orchestrator: runs the profile's **Linux and Windows** legs in phase order, from a **single shared T0**. Only this target can order across the two boxes (see §4.4). | new `cmd_attack_campaign` in `scripts/range.sh` |
| `… DWELL=1` | After a campaign run, stages the burst across the profile's `tempo` timeline (Tier-3, §5). Opt-in; **only** meaningful under `attack-campaign` because it needs the shared T0. | new `scripts/stage_attack_dwell.py` |

`APT=<slug>` resolves to `scenarios/apt/<slug>*.yml` via a new `slug:` key. An unknown slug **fails closed** with the list of known profiles. `MODE=cleanup` and `KEEP_RIG=1` keep working exactly as now (`scripts/range.sh:461`, `:537`).

### What the operator sees

```text
$ make attack APT=apt41
[range] profile: apt41 (APT41 / Double Dragon) — Linux leg, 7 executable ART steps (registry-valid)
[range] running ATT&CK kill-chain (run) on i-0abc… ; telemetry -> auditbeat/sysmon/filebeat
kill-chain run starting (20:41:07Z) — 7 stages, pinned bash atomics [profile=apt41]
===== [Execution] T1059.004 (Unix shell foothold) : run (20:41:08Z) =====
===== [PrivilegeEscalation] T1548.001 (setuid) : run (20:41:11Z) =====
===== [Persistence] T1543.002 (systemd service 'storesyncsvc') : run (20:41:14Z) =====
…
===== [Exfiltration] T1048.003 (exfil over alt protocol) : run (20:42:29Z) =====
kill-chain run complete (20:42:30Z)
[range] auto-cleanup (KEEP_RIG=1 to skip): scrubbing Linux rig telemetry + tooling
[range] run manifest -> .runs/attack-linux.json (…; 7 techniques; profile=apt41)
```

The `profile=apt41` tag threads from the runner banner (`run-killchain.sh:58`) into `.runs/attack-linux.json` (`range.sh:401`), so `make coverage` scores *this campaign* and the SIEM digest reads as one attributable intrusion.

---

## 2. APT catalog

Plain English: the honest question for an operator is not "how many techniques" but "which profiles run **today** on the default single box vs. which need P3 atomics or a terraform flag." So the table drops invented fire-counts (the real registries are only 27 Linux + 20 Windows entries, heavily weighted to generic discovery — strip each profile's gated/DENY'd steps and several collapse onto the same ~15 generic atomics with cosmetic renames). Columns are qualitative and derived from the two registries.

**Runs now, on the default single box, no new tooling:** `apt29`, `fin6` (Linux, both manifests already exist); Windows starters (`fin7`, `apt3`, `apt10`) after the P2 Windows selector. **Everything else** needs P3 registry additions (LD_PRELOAD, DLL side-load, LSASS/SAM dump…) or a terraform flag (`enable_ad`, `enable_cloud`, `enable_c2`).

| Profile | Aliases | ATT&CK | Motivation | Platforms | Tempo shape | Runs today from registry | Needs P3 atoms | Gated (flag) | Hard gap (never) |
|---|---|---|---|---|---|---|---|---|---|
| **apt29** | Cozy Bear, Midnight Blizzard | G0016 | Espionage (stealth) | Win+Linux | slow, ~21–30d | exec, deobf, hidden-file, secsw-disco, multi-persist, log-clear (Linux ✓) | — | Azure→AWS (`enable_cloud`) | real M365/Azure SaaS |
| **fin6** | Skeleton Spider, Magecart-6 | G0037 | Financial (POS) | Win(+Linux) | moderate, ~2–3wk | discovery→collection→exfil (Linux ✓) | LSASS/SAM cred dump | AD lateral (`enable_ad`) | POS-memory scraping |
| **fin7** | Carbon Spider, Sangria Tempest | G0046 | Financial (POS) | Windows | paced, wks–months | recon, LOLBins, Run-key persist, exfil | DLL side-load, WMI-sub | AD lateral (`enable_ad`) | real ransomware finale |
| **apt3** | Gothic Panda, Buckeye | G0022 | Espionage | Windows | fast open, patient middle | recon, exec, persist, exfil | UAC bypass, accessibility | AD lateral (`enable_ad`) | browser 0-day (T1203) |
| **apt10** | menuPass, Cloud Hopper | G0045 | Espionage (IP theft) | Windows | slow, wks–months | recon, persist, collection | DLL side-load | AD + MSP pivot (`enable_ad`) | real MSP supply chain |
| **apt41** | Double Dragon, Winnti | G0096 | Espionage **+** financial | Win+Linux | hybrid: fast open, ~21d dwell | exec, setuid, systemd-svc, /etc/passwd read, archive, C2, exfil (Linux ✓) | LD_PRELOAD, DLL side-load, `storesyncsvc` signature | AD (`enable_ad`), Azure→AWS | n-day pub-app exploit (T1190) |
| **wizard-spider** | UNC1878, Conti/TrickBot | G0102 | Ransomware | Win+AD | smash-and-grab, 1–5d | recon, persist, discovery | LSASS dump | AD lateral (`enable_ad`) | real encryption (T1486) |
| **sandworm** | APT44, Seashell Blizzard | G0034 | **Destructive** | Linux+Win+ICS | single-shot, then wipe | discovery + persistence **only** | systemd-svc signature | — | wiper/MBR/ICS — **DENY-listed** |

**Sandworm is relabelled honestly, not sold as a headline.** Its identity is destruction (NotPetya/Industroyer). The destructive finale is DENY-listed and must never run (`generate-killchain.py:70`), so the profile emulates **discovery + persistence only**, with the finale *intentionally absent*. Emulating "the wiping group" with a reversible `/tmp` overwrite would be faking coverage of a gap technique — so we don't. `apt29` and `fin6` are the strongest Linux profiles that genuinely run today; `apt41` becomes strong on Linux at P2 and gains its LD_PRELOAD signature at P3.

---

## 3. Profile definition format — one executable source of truth

Plain English: the two existing `scenarios/apt/*.yml` are scoring-only today (`command:` is prose — `"ART T1059.004 (pinned tests) — see killchain.generated.sh"`, `apt29-…yml`). We add structured routing fields so the same file *executes* too, without breaking its `make coverage` role, and we add a CI check so what-executes can never drift from what-is-scored.

### Schema extension (`scenarios/schema.json`)

The schema sets `additionalProperties: false` on the root (`:6`), on `kill_chain[]` items (`:21`), and on `ground_truth` (`:34`) — so every new field must be declared. Add:

- **Root:** `slug` (string, **required** — the `APT=` key) and a `tempo` block (§5).
- **`kill_chain[]` items** — optional executable fields alongside the existing `id/executor/command` (`:20`, `:26`):

```jsonc
"technique": { "type": "string", "pattern": "^T[0-9]{4}(\\.[0-9]{3})?$" },
"tool":      { "enum": ["art","purplesharp","empire","netexec","sliver","dnscat2",
                        "merlin","nimplant","cloud-stratus","cloud-pacu","none-gap"] },
"art_tests": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
"overrides": { "type": "object" },                      // VALIDATED against an allowlist before merge (§4.2)
"phase":     { "enum": ["foothold","dwell","escalation","burst"] },
"gated":     { "enum": ["enable_ad","enable_cloud","enable_c2"] } // step SKIPPED unless flag set
```

`executor` (`:26`) stays for back-compat/coarse category; `tool` mirrors the research `range_tool` vocabulary 1:1.

### Worked example — `scenarios/apt/apt41.yml` (excerpt) — validated against the real registry

Every executable step below draws **only** from techniques present in the Linux CHAIN (`generate-killchain.py:25`), so `make attack APT=apt41` does **not** abort. The marquee LD_PRELOAD signature (`T1574.006`) is *deliberately absent here* — it is not in the registry yet and arrives in P3 (§7). This is the corrected flagship: it runs at P2 and it passes its own CI invariant.

```yaml
name: apt41-cross-platform-espionage
slug: apt41
mitre_techniques: [T1059.004, T1548.001, T1543.002, T1003.008, T1560.001, T1071.001, T1048.003]
tempo:
  dwell_days: 21
  phases:                       # phase -> days to backdate + jitter band (hours)
    foothold:   { day_offset: 21, jitter_h: 6 }
    dwell:      { day_offset: 14, jitter_h: 48 }
    escalation: { day_offset: 7,  jitter_h: 24 }
    burst:      { day_offset: 0,  jitter_h: 2 }
kill_chain:
  - id: initial-access
    host: linux
    technique: T1190
    tool: none-gap                # honest gap: egress-locked, no public app tier. NOT executed, NOT scored.
    executor: atomic-red-team
    command: "n-day public-app exploit — NO RANGE SURFACE (assume-breach start)"
  - id: exec-unix-shell
    host: linux
    technique: T1059.004
    tool: art
    art_tests: [5, 8, 9]          # registry default; explicit here for audit
    phase: foothold
    executor: atomic-red-team
    command: "ART T1059.004 tests 5,8,9 — Unix shell foothold"
  - id: privesc-setuid
    host: linux
    technique: T1548.001
    tool: art
    art_tests: [4, 9, 10]
    phase: escalation
    executor: atomic-red-team
    command: "ART T1548.001 — setuid/setgid abuse"
  - id: persistence-systemd
    host: linux
    technique: T1543.002
    tool: art
    art_tests: [1]
    overrides: { }               # service-name signature ('storesyncsvc') applied via REWRITE, not a raw ART arg
    phase: foothold
    executor: atomic-red-team
    command: "ART T1543.002 — systemd service persistence (apt41 'storesyncsvc' signature)"
  - id: cred-access-passwd
    host: linux
    technique: T1003.008
    tool: art
    art_tests: [1, 3]
    phase: escalation
    executor: atomic-red-team
    command: "ART T1003.008 — /etc/passwd & /etc/shadow read"
  - id: collection-archive
    host: linux
    technique: T1560.001
    tool: art
    art_tests: [7]
    overrides: { input_file_folder: /etc/hostname, output_file: /tmp/.backup.tgz }  # allowlisted /tmp target
    phase: burst
    executor: atomic-red-team
    command: "ART T1560.001 — tgz archive staged to /tmp/.backup.tgz"
  - id: c2-http-beacon
    host: linux
    technique: T1071.001
    tool: sliver                 # planned; falls back to pinned ART T1071.001[3] until enable_c2 lands (§4.4)
    art_tests: [3]               # the pinned interim stand-in — REQUIRED so the step executes today
    phase: dwell
    executor: atomic-red-team
    command: "Sliver intra-VPC HTTP beacon (interim: ART T1071.001 test 3)"
  - id: exfil-alt-protocol
    host: linux
    technique: T1048.003
    tool: art
    art_tests: [8]
    phase: burst
    executor: atomic-red-team
    command: "ART T1048.003 — exfil over alternate protocol"
  - id: cred-access-ntds
    host: windows
    technique: T1003.003
    tool: netexec
    gated: enable_ad             # SKIPPED on the default single-box range; excluded from ground_truth
    phase: escalation
    executor: atomic-red-team
    command: "NetExec --ntds against the enable_ad DC"
ground_truth:
  # == the set of `technique` across executable steps that are NOT none-gap and NOT gated-off.
  techniques: [T1059.004, T1548.001, T1543.002, T1003.008, T1560.001, T1071.001, T1048.003]
  iocs: ["storesyncsvc", "/tmp/.backup.tgz"]
  sentinel: "CSRAPT41"
expected_detections: [ … ]        # unchanged; still drives coverage's per-detection assertion
```

### The CI invariant (moved into P1, with a golden test)

Plain English: the one guarantee prose manifests can't give is "what runs == what's scored." A CI check (`make verify`) asserts:

1. `ground_truth.techniques` **equals** the set of `technique` values across executable steps that are **not** `none-gap` and **not** gated-off — computed by the same profile-flattening code the generator uses, so they can't diverge. In the example above both equal `{T1059.004, T1548.001, T1543.002, T1003.008, T1560.001, T1071.001, T1048.003}`; `T1190` (none-gap) and `T1003.003` (gated) are correctly excluded from both.
2. Every executable `tool: art` step's `technique` **exists in the registry** (else the generator aborts, §4.2).
3. **Golden test:** `generate-killchain.py` with no `--profile` produces a file **byte-identical** to the committed `killchain.generated.sh`. This locks the promise that `make attack` (no APT) is unchanged.

---

## 4. Selector wiring — exact repo touchpoints

Plain English: `APT=<slug>` travels **Makefile → range.sh → generator → `killchain.<slug>.generated.sh` (uploaded to S3) → box → `run-killchain.sh` → `.runs/attack-*.json` → coverage**, and every hop is an existing seam plus one narrow addition.

### 4.1 Makefile + generation

Thread `APT`/`DWELL` through the attack targets and add a per-profile generation target. Generated profile files are **committed and auditable** (base64 blobs + plaintext audit comments), exactly like `killchain.generated.sh` today; generation still happens **off-range** — the box never regenerates.

```make
attack:            ## APT=<slug> fires one profile; empty = full chain
	APT=$(APT) ./scripts/range.sh attack $(MODE)
attack-windows:
	APT=$(APT) ./scripts/range.sh attack-windows
attack-campaign:   ## APT=<slug> [DWELL=1] both hosts, phase order, shared T0
	APT=$(APT) DWELL=$(DWELL) ./scripts/range.sh attack-campaign
gen-killchain:     ## APT=<slug> regenerates that profile's file; empty = default full chain
	uv run --with pyyaml python provisioning/linux/attack/generate-killchain.py \
	  $(if $(APT),--profile scenarios/apt/$(APT).yml --out provisioning/linux/attack/killchain.$(APT).generated.sh)
```

### 4.2 Generator: filter, don't fork — and treat `overrides` as untrusted

Plain English: refactor the hardcoded `CHAIN` into a **pinned technique registry**, add a `--profile` filter, and — the sharpest fix from review — validate profile `overrides` against a positive allowlist **before** merge, plus give DENY *scope* checks, because today's DENY (`generate-killchain.py:70`) is a purely *syntactic* blocklist (`rm -rf /`, mkfs, dd-of-disk, reboot) that would **not** catch an override repointing `T1485 file_to_overwrite` to `/etc/passwd` or `overwrite_source` to `/dev/sda`.

- **Registry.** The 27 Linux entries become `REGISTRY[technique] = (tactic, default_tests, default_overrides)`. The Windows 20 entries become `REGISTRY[technique] = (tactic, default_tests, default_overrides, default_clean)` — the **4th slot preserves the CHAIN's 5th `do_clean` element** (`generate-killchain-windows.py:36`), so `T1547.001` still **persists** (no cleanup, `:55`) and `T1053.005` still self-cleans (`:56`). Flattening to a 3-tuple would silently drop that persist-vs-clean distinction.
- **No `--profile`** → emit the registry in current order → `killchain.generated.sh` is byte-identical (golden test, §3). `make attack` unchanged.
- **With `--profile <yml>`**, for each executable `tool: art` step in profile order:
  1. look up `technique` in `REGISTRY` — **if absent, abort** (this is what enforces "only pinned, never a bare technique"; a profile cannot invent an unvetted atomic);
  2. use the step's `art_tests` if present, else the registry default;
  3. **validate `overrides` against a positive allowlist**, then deep-merge over the registry default. The allowlist confines: destructive-capable target paths (`file_to_overwrite`, `file_or_folder`, `output_file`, `search_path`, `input_file_folder`) to `/tmp` or `/var/tmp` scratch (or explicitly-safe read paths like `/etc/hostname`); `overwrite_source ∈ {/dev/zero, /dev/urandom, <scratch file>}`. Anything else → **abort**. Only registry defaults are audited-trusted; profile overrides are low-trust input.
  4. render → **`deny_check`** (`:160`) → **`apply_rewrite`** (`:134`, incl. the `storesyncsvc`/`syslogd`/`example.com` cosmetic renames, `:89`/`:99`/`:108`) exactly as today;
  5. additionally, **`deny_check` gains scope guards** for the destructive-capable techniques (`T1485`, `T1070.004`, `T1222.002`, `T1561`, `T1490`): the rendered target must resolve under scratch, not a system path — defence-in-depth so even an allowlist bug can't render a destructive command.

Because steps 4–5 are the *same* audited render/DENY/rewrite path, a profile is strictly a **subset selector + allowlisted override layer** over an already-verified registry — never a new code path that could smuggle in a destructive command.

Non-ART steps are written to a **per-host** plan file (§4.4): Linux tools → `killchain.<slug>.linux.plan.json`, Windows tools → `killchain.<slug>.windows.plan.json`. The Windows generator gets the identical treatment and keeps technique IDs out of the executed `.ps1` by design (audit → stderr, `generate-killchain-windows.py:269`), so the profile's technique list for the manifest comes from the **YAML**, not from grepping the `.ps1`.

### 4.3 Runner + the range.sh delivery fix (two real bugs)

Plain English: `run-killchain.sh` already sources whatever `KC_GENERATED` points at (`:20`), so firing a profile needs **no runner change** — but `range.sh:434` as written won't get the profile file onto the box and won't set `KC_GENERATED`. Both must be fixed.

Today the host command is:
```bash
cmd='… [ -f /opt/range/linux/attack/run-killchain.sh ] || { aws s3 cp s3://…/provisioning/linux/attack /opt/range/linux/attack --recursive …; }; bash /opt/range/linux/attack/run-killchain.sh '"${mode}"
```
Two bugs against a profiled run: (1) the self-heal only re-syncs **if `run-killchain.sh` is missing** — a profile file generated *after* provisioning is never pushed to an already-provisioned box; (2) it runs a **bare** `run-killchain.sh ${mode}` with no `KC_GENERATED`.

Fix (`scripts/range.sh:424` / `:434`):
1. A `make` / `range.sh` step **uploads the specific profile file** to the bucket: `aws s3 cp provisioning/linux/attack/killchain.<slug>.generated.sh s3://<bucket>/provisioning/linux/attack/`.
2. The host command **unconditionally re-syncs that one file** (`aws s3 cp s3://…/killchain.<slug>.generated.sh /opt/range/linux/attack/`) and **prepends** the env:
   ```bash
   KC_GENERATED=/opt/range/linux/attack/killchain.<slug>.generated.sh \
     bash /opt/range/linux/attack/run-killchain.sh ${mode}
   ```
The `KC_STAGES` loop, per-stage timeout, `KC_DRYRUN`, and scratch-dir behaviour (`run-killchain.sh:23`, `:50–59`) are untouched.

### 4.4 Non-ART tools — routed per host, ordered by the campaign orchestrator

Plain English: the review's sharpest structural point — `run-killchain.sh` runs on the **Linux SIEM box** and has no way to reach the **Windows victim**, and `make attack` / `make attack-windows` are two **independent** SSM calls (`range.sh:424`, `:474`). So there is no single runner that can sequence a cross-host chain. The design honours that reality:

- **Per-host dispatch, on the host that owns the tool.**
  - Linux non-ART (Sliver Linux beacon, dnscat2 client) → a small dispatcher invoked by `run-killchain.sh` on the Linux box, walking `killchain.<slug>.linux.plan.json` **after** the ART stages, in `phase` order.
  - Windows non-ART (PurpleSharp, Empire, NetExec) → `attack-tools.ps1` reads `killchain.<slug>.windows.plan.json` on the Windows box.
- **Cross-host phase ordering lives in `make attack-campaign` (a new `cmd_attack_campaign` in `scripts/range.sh`), never in a runner.** It issues both SSM calls and interleaves by `phase`, and it is the **only** target that writes a **single shared T0** (§5.6). `make attack APT=…` / `make attack-windows APT=…` remain single-host and unordered across hosts — stated plainly so nobody expects a shared timeline from two independent runs.
- **PurpleSharp needs real param plumbing — it is not "already wired."** Today `attack-tools.ps1:131` runs `& $psharp /t $technique /c 1` over a **hardcoded** `$techniques` list, and `-RunScenario` (`:39`) takes no technique argument; `range.sh:509` calls it bare. Profile-selecting PurpleSharp requires a new `-Techniques` param through `attack-tools.ps1` **and** through the SSM command string at `range.sh:509`.
- **C2 servers must be placed, or the tool is `none-gap`.** dnscat2 (DNS) and Merlin (QUIC) need a *listener*; on an egress-locked single-victim + single-SIEM topology there is nowhere intra-VPC to host one without contaminating the detection box. Resolution: C2 listeners require a new terraform flag **`enable_c2`** that stands up a **dedicated ephemeral intra-VPC redirector box** (dies with `make destroy`). Until `enable_c2` lands, every C2 step **falls back to its pinned ART C2 stand-in** already in the registry (`T1071.001[3]`, `T1071.004[1]`, `T1105[27]`) — which is exactly why the Sliver step in §3 also carries `art_tests: [3]`. No C2 step is listed as routable without either a placed server or a pinned fallback.
- **Gated steps.** `gated: enable_ad|enable_cloud|enable_c2` → if the terraform flag is off, the dispatcher **logs `SKIP gated:<flag>` and continues** (never fails the run). NetExec/cloud/C2 steps only fire when their infra exists.

### 4.5 Run manifest + coverage

Plain English: `make coverage` already scopes itself to the run manifest, so a profiled run needs only two small edits and no coverage-logic change for the burst case.

`write_run_manifest` (`range.sh:401`) greps the generated file for `T####`; change the hardcoded source to the **profile's** generated file, read Windows techniques from the **profile YAML** (not the `.ps1`), and add `"profile": "<slug>"` to `.runs/attack-<host>.json`. `coverage.sh` already reads `attack-<host>.json`'s `start/end/techniques` (`:123`, `:128`) and scopes its window + Sigma set to that run — so a profiled burst is scored against exactly its own window with **zero coverage changes**. (The dwell case needs the extra `*-baseline-*` detection in §5.4.)

---

## 5. Per-APT timestamp / dwell emulation — building Tier 3

Plain English: Tier 1 (dataset rebase) is built; Tier 3 gives the **live attack** dwell time by reindexing backdated phase-slices into a normal `*-baseline-*` index while the burst stays live at T0. It reuses the exact functions Tier 1 proved out in `scripts/ingest_security_datasets.py`. `DWELL=1` is opt-in and, per §4.4, only meaningful under `make attack-campaign` (it needs a shared T0).

### 5.1 The reuse

| Need | Existing function |
|---|---|
| Seeded, deterministic, business-hours placement | `dataset_anchor_epoch()` (`ingest_security_datasets.py:267`) |
| Shift `@timestamp` only, return NEW docs, never mutate | `rebase_docs()` (`:298`, contract at `:305–306`) |
| Resolve `T0` from `.runs/…` `end`, fail closed | `resolve_anchor_epoch()` (`:329`) |
| Record the widened search window for coverage | `write_baseline_manifest()` (`:371`) |
| Epoch↔ISO helpers | `_parse_iso_epoch` / `_epoch_to_iso` (`:113`, `:129`) |

### 5.2 The partition-key trap (already solved)

Live telemetry lands in data streams `.ds-auditbeat-*` / `.ds-winlogbeat-*`, whose `@timestamp` is the partition key — you **cannot** backdate in place. Tier 1's solution: write backdated copies to a **normal index** `auditbeat-baseline-*` / `winlogbeat-baseline-*` that still matches the `auditbeat-*` / `winlogbeat-*` pattern the MCP profiles. Rewrite `@timestamp` only; leave `event.ingested = now` (correct — historical logs backfilled now; this is the exact `rebase_docs` contract at `:305–306`).

### 5.3 Mechanism — `scripts/stage_attack_dwell.py` (new, DWELL=1 only)

- **Attributing events to phases.** The burst runs in ~2 min in kill-chain order, and each step declares a `phase`. To map each live event to a phase without guessing, the runners emit a **machine-readable stage sidecar on the box** and ship it back via S3 (see §5.5) — `.runs/attack-<host>-stages.json` = `[{key, technique, phase, start, end}]`. Each live event's `@timestamp` falls in exactly one stage slice → that step's `phase`.
- **Staging.** For `phase ∈ {foothold, dwell, escalation}`, reindex the slice's events into the baseline index with:
  ```
  new_ts = T0 − phase.day_offset·86400 + seeded_jitter(sha256(slug|technique|orig_id), phase.jitter_h)
  ```
  bounded to business hours (reuse `dataset_anchor_epoch`'s hour derivation) and capped `≤ T0`. Copies get a deterministic `_id = sha256(orig_id|phase)` so re-running `DWELL=1` is idempotent (matches Tier 1's `_id` contract).
- **`burst` stays live at T0.** So the timeline reads *"quiet foothold three weeks ago → escalation last week → hands-on-keyboard burst now."*

Per-APT offsets come from `tempo.phases`: apt41/apt29/apt10/sandworm ≈ 21-day (`foothold T-21d → dwell T-14/-7d → burst now`); wizard-spider compressed (`foothold T-3d → escalation T-1d → burst now`). Do **not** stretch a ransomware crew to 21 days.

### 5.4 Two breaks the review caught — both must be fixed

- **DWELL=1 doubles the telemetry unless the live originals are deleted.** Reindexing the foothold/escalation slices into `*-baseline-*` **backdated** while leaving the originals live at T0 means every backdated technique now exists **twice** — once at T-21d and once in the burst — corrupting the "quiet three weeks ago" narrative. Fix: after reindex, `_delete_by_query` the copied slices from the live `.ds-auditbeat-*` / `.ds-winlogbeat-*` stream (only the `foothold/dwell/escalation` slices; the `burst` slice stays). This must be an explicit step in `stage_attack_dwell.py`, not an assumption.
- **coverage.sh would report the dwelled events as false MISSES.** Its baseline detection triggers only on `case "$INDICES" in securitydatasets*)` (`coverage.sh:55`); dwell indices are `auditbeat-baseline-*` / `winlogbeat-baseline-*`, which don't match — so `IS_BASELINE` stays 0 and it uses the **burst** window (`:123`). Worse, a normal `INDICES=auditbeat-*` run **also matches `auditbeat-baseline-*`** and searches the backdated copies with only the burst window → T-21d events fall outside → reported as misses. Fix (two edits to `coverage.sh`): add `*-baseline-*` to the baseline-scope `case` (`:55`), and in the manifest-selection branch (`:120`) pick `.runs/dwell-<slug>.json` for those indices (in addition to `baseline-datasets.json`).

### 5.5 Window plumbing + the on-box stage sidecar (budget it — not "one line")

`stage_attack_dwell.py` calls `write_baseline_manifest()` (`ingest:371`) to emit `.runs/dwell-<slug>.json` in the **same shape** as `baseline-datasets.json` (`{index, window_days, since, until, techniques}`), with `since = T0 − dwell_days − pad`. Because `coverage.sh` reads either `start/end` **or** `since/until` (`:128`), the widened window flows through once §5.4's detection is added — "data and query window move together."

The stage sidecar is **more than a print**: per-stage wall-clock is known only *on the box*, and `run-killchain.sh:58` emits date-less, second-granular human text that SSM truncates in `StandardOutputContent`. So each runner (`run-killchain.sh`; the Windows `Invoke-Step`, `generate-killchain-windows.py:207`) must **write a machine-readable file on the box and ship it back via S3**, mirroring the profile-file S3 path in §4.3. Budget this as real work.

### 5.6 Cross-host shared T0

Plain English: DWELL anchors T0 per host from `.runs/attack-<host>.json`; two `make` invocations give two `run_start`s → two anchors → an apt41 axis where "Windows escalation is T-7d relative to Linux foothold T-21d" is impossible. Fix: `make attack-campaign` (§4.4) writes a **single** `.runs/campaign-<slug>.json` with one shared `T0`, and `stage_attack_dwell.py` resolves its anchor from that campaign manifest (via `resolve_anchor_epoch`, `:329`) for **both** hosts. Cross-host DWELL is therefore available **only** through `attack-campaign`, and the doc says so rather than implying two independent runs can share a timeline.

### 5.7 Determinism, default-off, and the tempo limitation

Pure function of `(slug, technique, orig_id, T0, tempo)` — no `random()`, byte-identical re-runs; `DWELL` unset = live burst, no reindex, current behaviour preserved. **Stated limitation:** the 4-bucket model (`foothold/dwell/escalation/burst` → fixed day-offsets) is a **linear back-shift**. It captures direction correctly (apt29 slow, wizard-spider fast, sandworm single-shot) but **cannot** represent fin7's "many small business-hours sessions over months" vs. wizard-spider's "1–5d smash-and-grab" beyond different day numbers — both collapse to the same four buckets. This is a known coarseness, not a bug; documented rather than over-engineered.

---

## 6. How each hard constraint is honoured

| Constraint | How |
|---|---|
| **Teardownable** (`make destroy` → $0) | No new standing infra. Profile `.yml` + generated files are in-repo; `.runs/*.json` are local; baseline/dwell indices live in the range ES and die with it. New tools (Sliver/Empire/NetExec/AD/cloud) and the `enable_c2` redirector box are **baked/stood-up behind terraform flags** — they vanish with the box. `cost-check.sh` unaffected. |
| **Egress-locked private subnet** | No runtime internet on the victim. ART cradles already rewrite to `example.com`/intra-VPC (`generate-killchain.py:99`/`:108`). C2 listeners run **intra-VPC** only behind `enable_c2`; absent it, C2 steps fall back to pinned ART atomics (§4.4). Cloud steps go through the VPC S3 endpoint. Any step needing real egress is `none-gap`. |
| **Range-only execution** | Generators only *render* (`generate-killchain.py`, `-windows.py`); all execution is via SSM on the boxes (`range.sh:434`, `:509`). Profiles change *which* atomics render/run; the never-run-locally rule is untouched. |
| **Only pinned, verified-safe tests** | A profile step **must** name explicit `art_tests` **and** its technique **must** exist in the pinned `REGISTRY` — else abort (§4.2). `overrides` are allowlist-validated and destructive-scope-DENY'd **before** merge (§4.2), closing the hole where an allowed technique (`T1485`, `T1222.002`) is repointed at a system path. New atomics (LD_PRELOAD, DLL side-load, LSASS comsvcs, SAM reg-save, UAC bypass, WMI subscription) enter the registry only after individual safe-test verification. |
| **Scrub-compatible** | Benign signature names (`storesyncsvc`, `syslogd`, `/tmp/.backup.tgz`) don't collide with `scrub_attack_telemetry.py`'s `CMDLINE_MARKERS`/`PATH_MARKERS` (`:43`, `:57`), so they survive the scrub as genuine technique telemetry. **Enforcement is mechanised, not asserted:** (a) fix the existing PurpleSharp leak — `SysCacheSvc.exe` is not in `PATH_MARKERS` (`:57`) and its `/t T####` command line is reported by the residual probe (`attack-tools.ps1:109`, `scrub:159`); rewrite the invocation so the executed line carries no bare ATT&CK id (mirroring `generate-killchain-windows.py:269`) and register the tool's file path; (b) every new tool (Sliver/Empire/NetExec/dnscat2) registers its process/file fingerprints in `CMDLINE_MARKERS`/`PATH_MARKERS`; (c) a **CI test runs `residual_tells()` (`scrub:136`) against a post-scrub fixture and fails on any nonzero tell** — that is the enforcement mechanism. |
| **Validate in `docker run ubuntu:22.04` first** | The generator refactor, override allowlist, and `stage_attack_dwell.py` are pure Python — unit-tested offline (determinism/bounds/idempotency, allowlist reject-cases) + `KC_DRYRUN=1 run-killchain.sh` for parse validation (`run-killchain.sh:23`). Any new **provisioning** (baking Sliver/Empire/NetExec, `enable_ad`, `enable_c2`) is validated in a local `ubuntu:22.04` container before any `make up`, per project rule. |

---

## 7. Phased implementation

Plain English: each phase ships independently and leaves `make attack` (no `APT`) untouched. The apt41 phasing contradiction from review is resolved: **P2 ships apt41's registry-valid subset** (which runs), and **P3 adds its LD_PRELOAD/`storesyncsvc` signature** to the registry.

| Phase | Deliverable | Key files | Effort |
|---|---|---|---|
| **P1** | **Linux ART-only selector + the CI guarantee.** Extend `schema.json` (`slug`, executable fields); make `apt29-*`/`fin6-*` executable; refactor `CHAIN→REGISTRY` + `--profile` + **override allowlist + destructive-scope DENY** in `generate-killchain.py`; thread `APT` through `Makefile`→`range.sh` incl. the **profile-file S3 upload + `KC_GENERATED` prepend fix** (§4.3); add `profile` to the run manifest; ship the **CI invariant + byte-identical golden test** (§3). `make attack APT=apt29` works end-to-end. | `scenarios/schema.json`, `scenarios/apt/*.yml`, `generate-killchain.py`, `Makefile`, `scripts/range.sh` | ~1.5 days |
| **P2** | **Windows + PurpleSharp param plumbing + apt41 (registry-valid).** Same `--profile` refactor in `generate-killchain-windows.py` incl. `default_clean`; add the `-Techniques` param to `attack-tools.ps1` and thread it through `range.sh:509`; ship `apt41.yml` (Linux leg, no LD_PRELOAD yet), `fin7.yml`. `make attack-windows APT=fin7` works. | `generate-killchain-windows.py`, `attack-tools.ps1`, `scripts/range.sh`, new `scenarios/apt/apt41.yml`, `fin7.yml` | ~1.5 days |
| **P3** | **Pin the signature atomics + route non-ART tools + scrub enforcement.** Add verified-safe adds to the registry (LD_PRELOAD `T1574.006`, DLL side-load, LSASS/SAM dump, UAC bypass, WMI subscription); upgrade apt41 with its LD_PRELOAD/`storesyncsvc` signature; add per-host `plan.json` dispatchers; bake + wire Sliver/dnscat2/Empire (behind `enable_c2`) and NetExec (behind `enable_ad`), each with a pinned ART fallback; **register scrub fingerprints + fix the `SysCacheSvc`/`/t T####` leak + add the residual-tells CI test**. | registries, `run-killchain.sh` + Windows dispatchers, `scrub_attack_telemetry.py`, `attack-tools.ps1`, provisioning, `terraform/variables.tf` | ~3–4 days + AD/C2 provisioning |
| **P4** | **Tier-3 dwell.** On-box stage sidecar (S3 round-trip) in both runners; `scripts/stage_attack_dwell.py` reusing the rebase functions incl. **delete-live-originals**; `.runs/dwell-<slug>.json`; **`coverage.sh` `*-baseline-*` detection + `dwell-<slug>.json` selection**; `DWELL=1` under `attack-campaign` only. Unit-tested offline + container-validated. | `run-killchain.sh`, Windows runner, new `stage_attack_dwell.py`, `coverage.sh`, `scripts/range.sh` | ~2 days |
| **P5** | **More profiles + campaign orchestrator + gated techniques.** Author `apt3/apt10/wizard-spider/sandworm(honest)/fin6-windows`; `cmd_attack_campaign` (both hosts, phase order, shared T0 §5.6); enable AD/cloud/C2-gated steps as flags land. | `scenarios/apt/*.yml`, `scripts/range.sh` | ~0.5 day per profile |

Recommended first slice: **P1 + P2** deliver the whole value proposition (`make attack APT=<slug>` on both hosts) with only selector plumbing, the two existing manifests, and one new Windows-capable profile — no new tools, no timing, no destructive surface, and the safety fixes (override allowlist, golden test, S3 delivery) land up front.

---

## 8. Risks, gaps, non-goals

**Gaps that stay gaps (do not fake coverage):**
- **Initial access.** No mail flow, no vulnerable public-app tier, egress-locked. Phishing (`T1566.x`), n-day exploitation (`T1190`, apt41's *defining* strength), browser 0-days (`T1203`) are `none-gap`; every profile **starts assume-breach** at on-host execution. Stated in each profile header — the single biggest fidelity limitation.
- **AD lateral movement + domain cred access.** RDP/SMB/PtH/Kerberoast/DCSync/NTDS are inert on the default single box. `gated: enable_ad` (NetExec) → `SKIP` until the DC + BadBlood/vulnerable-AD flag stands up. PurpleSharp can *forge* logon telemetry as an approximation, never real movement.
- **Cloud SaaS.** AWS-only, egress-locked. apt29/apt41 Azure/M365 tradecraft is *approximated* as AWS (`gated: enable_cloud`, Stratus/Pacu) and flagged "reads as AWS, not the real SaaS" — and **not** counted toward a profile's fidelity, since it is gated *and* wrong-cloud.
- **Destructive finales.** Real ransomware encryption (`T1486`), MBR/MFT wipe (`T1561.002`), shadow-copy deletion/reboot (`T1490`/`T1529`), bootkits are **DENY-listed and never run** (`generate-killchain.py:70`). The safe `/tmp`-scoped `T1485` overwrite is the only stand-in — a *safety* gap, deliberately kept. Sandworm is the honest casualty (§2).

**Risks:**
- **Approximate, not byte-for-byte.** Profiles reproduce ATT&CK telemetry + signature artefacts (renamed service, 5-min task, LD_PRELOAD entry), not genuine malware. Frame demos honestly.
- **New-tool scrub debt.** Any Sliver/Empire/NetExec/dnscat2 addition that skips fingerprint registration re-introduces a rig tell — gated by the residual-tells CI test (§6, `scrub:136`).
- **Registry drift on ART SHA bump.** Profiles pin test *numbers* at the current SHA; a bump must re-verify every referenced test. Keep the abort-on-missing-test guard.
- **Dwell attribution edge cases.** Events on a stage-slice boundary, or Beats shipping lag pushing an event past the burst window, can mis-attribute a handful of events. Deterministic and small — documented, not over-engineered (§5.7).
- **Tempo coarseness.** The 4-bucket model is a linear back-shift and cannot fully separate fin7's paced sessions from wizard-spider's smash-and-grab (§5.7).

**Non-goals:**
- No ICS/OT emulation (Sandworm's Industroyer/T0xxx set) — no SCADA on the range.
- No new detection tooling here (OpenCanary/JA4+/RITA/Suzaku are detection, out of scope).
- No always-on campaign timing — `DWELL=1` stays opt-in and campaign-only, so `make attack` and `make attack APT=<slug>` keep their fast, unchanged default behaviour.
- No standing artifacts — no golden AMIs, no persisted baseline indices; everything dies with `make destroy`.

---

## 9. Pre-existing bugs surfaced during review (fixed by this design)

Plain English: the adversarial review of this design turned up **four defects that already exist (or would be introduced) in the repo**, independent of the APT feature's value. They are called out here so they are tracked and fixed in the phase noted, not buried in the section prose.

| # | Bug | Where | Impact | Fix | Phase |
|---|---|---|---|---|---|
| 1 | **Profile file never reaches an already-provisioned box.** The attack self-heal re-syncs the runner **only if `run-killchain.sh` is missing**, then runs it **bare** with no `KC_GENERATED`. A profile file generated after provisioning is never pushed, and the runner would ignore it even if it were. | `scripts/range.sh:434` (`cmd_attack`) | `make attack APT=<slug>` would silently run the **default** chain, not the profile — a correctness failure masquerading as success. | Upload the specific `killchain.<slug>.generated.sh` to the bucket; make the host command **unconditionally re-sync that one file** and **prepend `KC_GENERATED=…`** before `run-killchain.sh`. | **P1** |
| 2 | **`DWELL=1` doubles the telemetry.** Reindexing the foothold/escalation slices into `*-baseline-*` backdated, while leaving the originals live at T0, makes every backdated technique exist **twice** — once at T-21d and once in the burst — corrupting the "quiet three weeks ago" narrative. | new `scripts/stage_attack_dwell.py` (§5.4) | The dwell timeline is self-contradictory; a hunter sees each foothold technique both backdated and live. | After reindex, `_delete_by_query` the copied `foothold/dwell/escalation` slices from the live `.ds-auditbeat-*` / `.ds-winlogbeat-*` stream (the `burst` slice stays). Explicit step, not an assumption. | **P4** |
| 3 | **`coverage.sh` false-misses dwelled events.** Baseline scope triggers only on `case "$INDICES" in securitydatasets*)` (`coverage.sh:55`); dwell indices `auditbeat-baseline-*` / `winlogbeat-baseline-*` don't match, so it uses the **burst** window. Worse, a normal `INDICES=auditbeat-*` run also matches `auditbeat-baseline-*` and searches the backdated copies with only the burst window → T-21d events reported as **misses**. | `scripts/coverage.sh:55`, `:120` | Detection coverage is under-reported whenever dwell is enabled — the loop's headline number goes wrong. | Two edits: add `*-baseline-*` to the baseline-scope `case` (`:55`); in manifest-selection (`:120`) pick `.runs/dwell-<slug>.json` for those indices. | **P4** |
| 4 | **Pre-existing scrub leak — PurpleSharp rig tell survives.** `SysCacheSvc.exe` (the renamed PurpleSharp binary, `attack-tools.ps1:115`) is **not** in `scrub`'s `PATH_MARKERS` (`scrub_attack_telemetry.py:57`), and its executed `/t T####` command line (`attack-tools.ps1:131`) carries a **bare ATT&CK id** that the residual-tells probe (`scrub:136`) reports — so the scrub leaves a "this is a lab rig" fingerprint behind. **This exists today, before any APT work.** | `provisioning/windows/attack-tools.ps1:115`,`:131`; `scripts/scrub_attack_telemetry.py:57` | A fresh investigation can fingerprint the range as a PurpleSharp test rig despite the auto-scrub. | Rewrite the invocation so the executed line carries no bare ATT&CK id (mirror `generate-killchain-windows.py:269`); add `SysCacheSvc`'s path to `PATH_MARKERS`; add a **CI test** that runs `residual_tells()` against a post-scrub fixture and fails on any nonzero tell. | **P3** |

> Bugs **1** and **4** are worth fixing **regardless of the APT feature**: #1 blocks any profiled run from working at all, and #4 is a live scrub gap in the current range. Both are pulled as early as their dependencies allow (P1 and P3).
