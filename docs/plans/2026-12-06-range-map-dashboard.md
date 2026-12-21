# Range map dashboard: plan and MVP estimate

Date: 2026-12-06. Status: built (tiers A and B), branch `feat/range-map-dashboard`; run it with `make range-map`.

## What was built, against this plan

- **As planned:**
  - the manifest (`provisioning/posture/plants.yaml`, with drift tests against `plant.sh` and `plant.ps1`);
  - read-only Linux and Windows probes;
  - the docker and EC2/SSM collectors;
  - the standard-library server on 127.0.0.1;
  - the page: map, list, drawer, timeline, KPIs, heartbeat;
  - the posture join (tier B).
- **Changed on the way:**
  - The Windows probe was written alongside the server, not last, because the state model needs it.
  - Probe checks are separated by tabs, not `|`, because the Windows ACL patterns use `|`.
  - Package checks share one `apt-cache` call (2 s per probe instead of 12 s).
  - Plant history is kept per box incarnation (container or instance id), so a rebuilt box starts at "not planted".
  - Posture findings count only if last seen since the box started.
  - Plants are matched to findings by explicit matchers written from real findings, not by guessing from paths, which over-matched (`less` matches "passwordless").
- **Restyled after the first demo run (2026-12-07):**
  - The page now looks like the vSphere Client (VMware's Clarity design language): a navy header, flat white cards and Clarity's status colours (green fixed, orange partial, red present, blue provisioning, grey off). A dark theme matching vSphere's is one click away. The colours in the tables below were the first version's.
  - Boxes show their OS logo (Linux, Windows; Font Awesome Free, CC BY 4.0) with a status badge, instead of "LNX"/"WIN" text.
  - Map boxes are cards (name, IP, status, plant counts and a plant bar) wired like a network diagram: the operator feeds a trunk, each row of boxes hangs off a bus, so no line crosses another box.
  - The timeline is a "Recent changes" table, like vSphere's Recent Tasks, under the map; the box list and drawer take the full height on the right.
- **Heartbeat sessions instead of polled health (2026-12-07):**
  - Polling had two faults besides its delay (EC2 and SSM every 15 s, plants every 60 s). A box showed Up as soon as its SSM agent registered, before its setup had started, so it read Up for the whole provisioning run and a failed setup never showed. And a hung box stayed Up for as long as SSM said Online.
  - Each running box now keeps one session open, the way a C2 framework tracks its implants (`provisioning/rangemap/watch.sh`, `watch.ps1`, `range_tools/rangemap_watch.py`): a heartbeat line every 2 s carrying the box's own setup state (its `ready` or `error.txt` file), and the plant check every 10 s, sent only when the answers change, where the session runs as root. The local box's session is `docker exec -i`; an AWS box's is an SSM Session Manager session (`AWS-StartNonInteractiveCommand`), which costs nothing extra on EC2. Run Command stays the plant check's fallback.
  - Health: Up, Provisioning or Setup failed from the heartbeat; Late after 8 s without one, Down after 20 s. EC2 and SSM are read every 3 s while a box is changing, every 15 s otherwise.
  - On the box the loop starts no process between heartbeats (bash builtins, PowerShell cmdlets), because the SIEM records every program started. It only reads, ends when the map goes, and ends after 55 minutes at the latest.
  - The SIEM (`install.sh`) and the Windows range box (`bootstrap.ps1`) now write the same `ready` and `error.txt` files as the posture targets.
  - What the AWS run (2026-12-07: win2022, dc2022, ubuntu2204, then the SIEM and the Windows range box) showed, and the code now does:
    - Linux uses `AWS-StartInteractiveCommand`: the terminal's hang-up ends the loop when the session ends.
    - Windows uses `AWS-StartNonInteractiveCommand` with `separateOutputStream`. Without it the agent sends the output only when the command ends.
    - Windows agents split the session command differently: 3.3.4851 with shlex rules, 3.3.5700 with Windows rules. So the Windows script holds no double quote and no backslash and goes in one pair of double quotes. The plant check travels with those two characters swapped for tokens, and PowerShell swaps them back.
    - The plant check on Windows runs in a second runspace, so a slow check never holds up a heartbeat.
    - Measured: a box shows Up within about a second of its setup writing `ready`. The longest gap between heartbeats was 2 to 3 s, and none of the map's heartbeat loops was left on any box after it stopped (two from hand-run tests needed `terminate-session`). On the SIEM the loop started no process.
  - This account's eu-west-2 VPC quota is 5, and 3 VPCs there are not the range's. The range and the posture network domain cannot both be up there at once until one is freed or the quota is raised.
- **Not done:** the IR-demo one-off commands as timeline events (the "Could" item).

## Summary

The dashboard is one local web page. A map of the range shows each box as up, late or down, with its IP, OS and how long ago it was last checked. A list sits beside the map. Clicking a box, on the map or in the list, opens a drawer with every plant on that box: its files, services, accounts and registry keys, and whether the plant is **present**, **remediated** (still there but made safe) or **removed**. When a remediation lands, the plant's state changes on screen and the change appears on a timeline.

**Estimate: about 6–7 hours of build time** for a demo-ready MVP (tier A below):

- the local Ubuntu 24.04 posture box fully live, with all 25 Linux plants checked;
- the AWS boxes on the map, with live health whenever they are up;
- the Windows plants listed, with checks written but not yet run against a live box.

**Tier B adds about 2 hours:** check the Windows plants on a live AWS posture box (one `make posture-up` cycle, roughly 15 minutes and some EC2 spend), and show the posture server's finding state next to each plant.

If I start tonight, tier A is ready well before a demo tomorrow.

## What exists today

From a read-only survey of this repo and of `~/CrowdSentinel` (file:line references are on branch `feat/ir-demo-obfuscated-plants`):

| Need | What exists | Gap |
|---|---|---|
| Box list | Range root: `siem-linux` and `windows` (`terraform/main.tf:121-146`). Posture network domain: win2025, win2022, dc2022, ubuntu2204 and ubuntu2404 (`terraform/posture-network-domain/variables.tf:106-127`). Local box: the Docker container `crowdsentinel-posture-ubuntu2404`, ssh on 127.0.0.1:2324 (`scripts/posture_local_linux.sh:33,153-155`). | Terraform outputs have no private IP for the posture targets or for the range Windows box, so read IPs from EC2 instead. |
| Up/down | Only inside wait loops and cost guards: SSM ping (`scripts/range.sh:74-82`), EC2 state (`scripts/cost-check.sh:44-46`), `docker inspect` (`posture_local_linux.sh:62-65`). The bootstrap writes a readiness marker (`/var/lib/posture-target/ready`). | No health check and no JSON. `make posture-status` prints terraform state as text. |
| Plants | Linux: 25 fixtures in `provisioning/posture/linux/plant.sh` (list at `:11-44`). Windows: 14 steps in `provisioning/posture/windows/plant.ps1:21-92`. dc2022: 2 weak AD CS templates (`windows/bootstrap.ps1:113-122`). | No manifest. Plants exist only as code and free-text output. On AWS without a package mirror, fixtures 1-3, 15-17 and 22 are skipped. |
| Presence checks | Nothing in the repo. Outside it, `~/posture-demo/runbooks/live-checks/check-windows.ps1` (PASS/FAIL per Windows plant after remediation) and the read-only `docker exec` checks in `~/posture-demo/runbooks/cli-runbook.md:170-196`. | Those checks need to become per-plant probes. |
| Remediation | The posture server's finding states (`CrowdSentinel/src/posture/findings/models.py`): new, open, reopened, fixed, plus excepted states. `remediate_verify` returns verified, partly fixed or not fixed (`remediation/verify.py:67`). Fixes either quarantine a file (`quarantine`, `quarantine_running`) or disable a line in it (`edit_file`) (`remediation/linux_fixes.py:14-28`). | Posture reports generic check IDs, so no finding is linked to a plant. |
| Web stack | None in the range. Its only dependencies are pyyaml, jinja2 and requests. | A small server is needed. Python's standard library is enough. |

The quarantine-or-edit split is what lets the dashboard tell **removed** (quarantined, so the artefact is gone) apart from **remediated** (edited in place, so the artefact is still there but neutralised).

## What we borrow from existing tools

| Pattern | From | How we use it |
|---|---|---|
| A box is late after interval × (1 + jitter) + grace, then dead | Covenant, Empire, Caldera | Health rule: Up, Late, Down |
| Relative last-seen time that ticks every second, absolute time on hover; next-check countdown that turns red when overdue | Mythic, Sliver | Every box row and node |
| Rows that are not active fade to 30% opacity; stale values greyed | Covenant, Security Onion | Down or stale boxes fade; nothing looks live when it isn't |
| Host label "name / IP / OS", then one line per planted weakness | GOAD lab diagram | Node labels and the plant lines in the drawer |
| A row of small dots per host, one per item, coloured by state | KYPO topology | Plant dots under each node |
| A ring split into segments by state | Grafana node graph (`arc__` fields) | Ring around each node: present, remediated and removed share |
| Green/red/grey grid with KPI tiles and a live round badge, pushed by server-sent events | CCDC Scoring Engine | Top-bar KPIs and the "Live" badge |
| Last-N results trend strip; drill-down rows of check, result, reason and time | Scoring Engine, Grafana status history | Plant history strip and the bottom timeline |
| Progress kept apart from outcome; stacked outcome bar; a MITRE ID per test | PurpleOps, VECTR | Stacked plant bar per box; MITRE chip per plant |
| A finding reopens when it is seen again | DefectDojo, Faraday, CrowdSentinel posture | "Regressed" state when a plant comes back |
| Click a node: related items light up, the rest dims; side panel with details | BloodHound CE, Caldera | Selecting a box highlights it on both the map and the list |
| Same icon language on the map and in the table | Cobalt Strike | One glyph set used everywhere |

Colours are from the defender's view: red means a weakness is present, teal means it has been fixed. KYPO colours its attack plan from the attacker's view, so its green means the attack succeeded; we don't follow that. Every colour is paired with a glyph so the page also reads in greyscale (Tol colour-blind-safe palette).

## Status vocabulary

**Boxes**

| State | Rule | Colour | Glyph |
|---|---|---|---|
| Up | Docker: running. AWS: EC2 running and SSM Online. Checked on time. | teal #009988 | solid dot with a pulse on each check |
| Late | last good check older than interval × 1.5 + 10 s | amber #DDAA33 | triangle; values dimmed |
| Down | container stopped or gone, EC2 stopped, or no good check for 60 s | red #CC3311 | ✕; edge turns red |
| Provisioning | EC2 running but the readiness marker not there yet | blue #0077BB | spinner |
| Not deployed | defined in terraform but not in state | grey #BBBBBB | hollow circle |

**Plants**

| State | Rule from the probe | Colour | Glyph |
|---|---|---|---|
| Present | every artefact there and still weak | red #CC3311 | ● |
| Partial | some artefacts fixed or gone, some still weak | orange #EE7733 | ◐ |
| Remediated | artefacts still there but none weak (disabled, commented out, permissions fixed) | teal #009988 | ✓ |
| Removed | every artefact gone | teal #009988 | struck-through bin |
| Regressed | was remediated or removed, now present again | red #CC3311 | ↺ badge |
| Not planted | never seen present on this box (for example skipped on AWS without a mirror) | grey | dash |
| Unknown | probe failed or box down; shows the last known state, hatched, "checked 14 min ago" | grey, hatched | ? |

"Not planted" matters. Without it, a plant that was skipped would show as "removed", which is false credit for the defender. The dashboard records the first time it sees each plant present on a box, in `.runs/rangemap-baseline.json`, and only plants seen present can later count as remediated or removed. So the dashboard must be running before or during planting. The demo flow below does this.

Examples of the probe rules, taken from the runbook checks:

| Plant | Present | Remediated | Removed |
|---|---|---|---|
| L06 setuid on find, env, awk | any of the three has the `s` bit | binaries there, no `s` bit | n/a (packaged binaries) |
| L07 sudo rules | active lines in `/etc/sudoers.d/developers` or `backup-agent` | files there, every line commented out | files gone |
| L10 root timer running a world-writable script | `sa-collect.timer` enabled and the script mode 0777 | unit disabled or masked, or the script no longer world-writable | unit files gone |
| L11 root shell socket on 127.0.0.1:6310 | `ipp-diag.socket` enabled or listening | disabled and stopped | unit gone |
| L20 `/etc/ld.so.preload` | the file lists `libsysperf.so.1` | entry removed, library still on disk | entry and library gone |
| W Run key LabUpd | value present | n/a | value gone |
| W LabSvc unquoted path | service there, path unquoted, Start ≠ 4 | Start = 4 or path quoted | service gone |

## Architecture

Everything runs locally and only reads. Files, each kept within the repo's 400-line guideline:

| File | Role |
|---|---|
| `provisioning/posture/plants.yaml` | Manifest. For each plant: `id` (L01–L25, W01–W14, AD1–AD2), title, category (vulnerable software, privilege, persistence, tampering), MITRE technique ID, target box types, and artefacts. Each artefact has a kind (file, unit, account, regkey, task, service, port, package), a path or name, and its present/remediated/removed rule. Lives next to the plant scripts it describes. |
| `range_tools/rangemap.py` | Pure logic: load and validate the manifest, turn probe results into plant states, apply the box health rule, diff two snapshots into timeline events. No I/O, so it is fully unit-testable. |
| `range_tools/rangemap_collect.py` | Collectors. Box list from `terraform output -json` for both roots plus `docker inspect` for the local box. Health and IP from `docker inspect`, and from `aws ec2 describe-instances` and `aws ssm describe-instance-information` (shelling out the way `range.sh` already does). Probes run once per box: `docker exec` for the local box, SSM `send-command` for AWS. |
| `range_tools/rangemap_probe.sh` and `range_tools/rangemap_probe.ps1` | Read-only probe scripts, built from the manifest. Each prints one JSON line per artefact: `{"plant":"L07","artefact":"/etc/sudoers.d/developers","exists":true,"weak":false}`. They use only `stat`, `test`, `getcap`, `systemctl is-enabled/is-active`, `grep`, `passwd -S`, `Get-ItemProperty`, `Get-ScheduledTask` and `Get-Acl`. |
| `scripts/range_dashboard.py` | Standard-library `ThreadingHTTPServer` on 127.0.0.1:8765. Routes: `GET /` (the page), `GET /api/state` (boxes, plants, states, last checked), `GET /api/events` (timeline), `POST /api/recheck/<box>` (box ID checked against the inventory). A background loop checks health every 10 s, probes the Docker box every 15 s and AWS boxes every 60 s, and caches results. |
| `range_tools/rangemap_static/index.html` | One page, inline CSS and vanilla JS, an inline SVG map with fixed positions, polling `/api/state` every 3 s. No build step and no CDN. |
| `Makefile` | `make range-map` starts it. |

Safety:

- Probes never run a plant's binary and never change a box.
- The dashboard has no plant, attack or remediation buttons.
- Probe commands are fixed strings from the manifest; no request data reaches a shell.
- It binds to 127.0.0.1 only and shows no credentials.
- No Atomic Red Team content is touched.

Speed: a Docker probe of 25 plants is one `docker exec`, well under a second. An SSM probe takes 2–5 s per box and is batched, so AWS states refresh about once a minute. The drawer shows "checked N s ago" and a Re-check button.

## Screen

```text
┌ RANGE MAP  ● Live   Boxes up 3/4   Plants 12 present · 9 remediated · 4 removed   62% fixed   checked 3s ago ┐
│                                                     │ BOXES                                            │
│  [ Range VPC 10.0.0.0/16 ]                          │ ● ubuntu2404  172.17.0.2 / :2324  Ubuntu 24.04  3s │
│     siem-linux ───────── windows                    │   ▇▇▇▇▇▇▇▇▇▇▇▇░░░░░░░░░░░ 12 · 9 · 4             │
│     (hub: telemetry edges, colour = freshness)      │ ● siem-linux  10.0.1.23        Ubuntu 22.04  8s  │
│  [ Posture network domain ]                         │ ▲ windows     10.0.1.40        Server 2022  2m   │
│     win2022  dc2022  ubuntu2204  ...  (not deployed)│ ○ win2022     —                not deployed      │
│  [ Local ]                                          │                                                  │
│     ubuntu2404 (docker)  ◔ ring · ●●●◐✓✓✓ plant dots│                                                  │
├─────────────────────────────────────────────────────┴──────────────────────────────────────────────────┤
│ 22:41:07  ubuntu2404  L07 sudo rules       present → remediated                                        │
│ 22:41:07  ubuntu2404  L11 root shell socket present → removed                                          │
└────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

Clicking a box opens a drawer over the list:

```text
ubuntu2404 · 172.17.0.2 (127.0.0.1:2324) · Ubuntu 24.04 · Up, checked 3s ago         [Re-check]  [x]
Filter: (All) (Present 12) (Remediated 9) (Removed 4)
Privilege
  ✓ L07  sudo rules                 T1548.003  remediated  /etc/sudoers.d/developers  (all lines commented)
  ● L06  setuid on find, env, awk   T1548.001  present     /usr/bin/find  -rwsr-xr-x
Persistence
  ⌫ L11  root shell socket          T1543.002  removed     ipp-diag.socket  (unit gone)
  ↺ L10  root timer                 T1053.006  regressed   sa-collect.timer  (back since 22:43)
```

Each plant row expands to show the probe's raw output for each artefact, which is the evidence behind the state.

MITRE IDs are filled in for every plant while writing the manifest and checked against ATT&CK. The four above are examples.

## Scope for tomorrow

**Must (tier A)**

- `plants.yaml` covering all 25 Linux fixtures, the 14 Windows steps and the 2 AD CS templates. A test checks that the manifest matches `plant.sh` and `plant.ps1`, so the two can't drift apart.
- Linux probe with the full rule set, tested on the real local box at each stage: planted, partly remediated, removed.
- Box health and IP for the local box, and for AWS boxes whenever terraform state shows them.
- Map, list, drawer, KPI bar, timeline and polling.
- Unit tests for every public function (the repo's test-per-function gate requires it), `make ci-local` and pre-commit all green.

**Should (still tier A)**

- The heartbeat pulse and next-check countdown.
- The regressed state.
- The Windows probe script, unit-tested for syntax and output parsing.

**Could (tier B, about 2 hours)**

- Run the Windows probe on a live posture box (`make posture-up` with win2022 and dc2022).
- Show the posture server's finding state next to the probe state (open, fixed or reopened, read from `crowdsentinel posture … -o json` or a report export). This puts the defender tool's view beside the ground truth.
- The IR-demo obfuscated plants as one-off "executed" events on the range boxes. They leave no artefacts, so they have no present or removed state.

**Won't (for now)**

- Authentication or multi-user access.
- Any button that changes a box.
- Drag-to-rearrange layout.
- Kibana integration.

## Build order and time

| # | Step | Estimate |
|---|---|---|
| 1 | Manifest: 25 Linux plants with artefacts, rules and MITRE IDs, plus the drift test against `plant.sh` | 1 h – 1 h 15 |
| 2 | `rangemap.py`: state rules, health rule, snapshot diff, tests first | 45 min |
| 3 | Linux probe generator and runner, then on the real local box: up, plant, all present; remediate a few by hand or through posture; check remediated vs removed | 1 h – 1 h 15 |
| 4 | Collectors (terraform, docker, EC2/SSM) and the HTTP server with its API, with tests | 1 h |
| 5 | Page: SVG map, list, drawer, KPIs, timeline, pulse | 1 h 15 – 1 h 30 |
| 6 | Windows manifest and probe (unverified live), with tests | 40 min |
| 7 | Run it for real: curl every endpoint, open the page, click every box, screenshot, check the console and network tabs; then `make ci-local` and pre-commit | 30 – 45 min |
| | **Tier A total** | **about 6–7 h** |
| 8 | Tier B: live Windows check on AWS, posture finding join | about 2 h, plus about 15 min waiting for AWS |

The critical path is steps 1 and 3: getting each plant's rule right and proving it on the real box. Everything else is ordinary web work.

## Demo flow

1. `make range-map` and open http://127.0.0.1:8765. The local box shows as not deployed.
2. `make posture-linux-up`, then `make posture-linux-plant`. The box turns Up with its IP, the plant dots fill in red, and the KPI bar shows 25 present.
3. Click the box: plants grouped by category, each with a MITRE chip and its artefacts.
4. Run the posture scan and an approved remediation through the posture MCP, as in your runbook. Plants flip to remediated (edited in place) or removed (quarantined). The timeline fills, the ring turns teal, and "% fixed" climbs.
5. Point at what is left on purpose (for example redis, whose drop-ins the runbook restores) and show it honestly still present.
6. Optionally, with the AWS range up, show the SIEM and Windows boxes on the map with live health.

## Risks

| Risk | Mitigation |
|---|---|
| A probe rule misclassifies a plant | Every Linux rule is checked on the real box in all three states (step 3); the drawer shows the raw evidence. |
| Windows rules unproven without AWS | Tier A labels them "not verified on a live box"; tier B proves them. |
| The posture scope in `~/posture-demo/scope.yaml` expires 2026-12-09 | Fine for tomorrow; renew it afterwards for later demos. |
| `make posture-linux-up` needs `POSTURE_SCAN_PUBKEY` | Already exported in your shell. |
| SSM probes are slow | Batched per box, cached, refreshed every 60 s; the drawer shows how old the data is. |
| The dashboard starts after planting, so the baseline is missing | Start it first (demo step 1). A missed plant shows as "not planted", never as falsely "removed". |

## Decisions for you

1. **Tier A only, or tier A then B?** Tier B needs one AWS posture spin-up.
2. **Branch.** I suggest `feat/range-map-dashboard` from `main`. The dashboard doesn't depend on the IR-demo branch, and that branch has uncommitted work.

## Sources

- Cobalt Strike session and target views: https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/ui_session-target-visualizations.htm
- Mythic active callbacks: https://docs.mythic-c2.net/operational-pieces/active-callbacks and https://github.com/its-a-feature/Mythic/blob/master/MythicReactUI/src/components/pages/Callbacks/CallbacksTableRow.js
- Sliver beacons: https://github.com/BishopFox/sliver/blob/master/client/command/beacons/beacons.go
- Havoc session graph: https://github.com/HavocFramework/Havoc/blob/main/client/src/UserInterface/Widgets/SessionGraph.cc
- Empire/Starkiller: https://github.com/BC-SECURITY/Empire/blob/main/empire/server/core/db/models.py and https://github.com/BC-SECURITY/Starkiller/blob/main/src/components/agents/AgentGraph.vue
- MITRE Caldera: https://github.com/mitre/caldera/blob/master/app/objects/c_agent.py and https://github.com/mitre/magma/blob/master/src/components/operations/Graph.vue
- Covenant: https://github.com/cobbr/Covenant/blob/master/Covenant/Core/CovenantService.cs
- GOAD: https://github.com/Orange-Cyberdefense/GOAD
- KYPO CRP: https://crp.kypo.muni.cz/media/3197111/tvcg19-supplemental-materials.pdf
- Scoring Engine (CCDC style): https://github.com/scoringengine/scoringengine
- Splunk Attack Range v5: https://www.splunk.com/en_us/blog/security/splunk-attack-range-v5-security-lab-guide.html
- VECTR outcomes: https://docs.vectr.io/user/recording-outcomes/
- PurpleOps: https://github.com/CyberCX-STA/PurpleOps
- DefectDojo finding states: https://docs.defectdojo.com/triage_findings/findings_workflows/finding_status_definitions/
- Faraday: https://github.com/infobyte/faraday/blob/master/faraday/server/models.py
- Velociraptor clients: https://docs.velociraptor.app/docs/clients/searching/
- Elastic Fleet agent health: https://www.elastic.co/docs/reference/fleet/monitor-elastic-agent
- Wazuh agent states: https://documentation.wazuh.com/current/user-manual/agent/agent-management/agent-connection.html
- Security Onion grid: https://docs.securityonion.net/en/2.4/grid.html
- BloodHound CE: https://bloodhound.specterops.io/analyze-data/explore/search
- Grafana node graph and status history: https://grafana.com/docs/grafana/latest/panels-visualizations/visualizations/node-graph/ and https://grafana.com/docs/grafana/latest/panels-visualizations/visualizations/status-history/
- NetBox topology views: https://github.com/netbox-community/netbox-topology-views
