# CrowdSentinel Range — Testing Suite Design (bottom-up QA pyramid)

> **Date:** 2026-07-18 · **Status:** Design + phased implementation. Offline foundations
> buildable now; live tiers run when a range is up (`make up`).
> **Scope:** A regression-proof, bottom-up test suite for the range's application/service
> code AND its infrastructure, that (a) tests every current function, (b) forces every
> *future* function to arrive with a test, and (c) is fully CI-integrable pre- and
> post-deployment, or triggerable standalone.
> **Grounded in:** the existing 4-tier pipeline (`.github/workflows/{pr,integration}.yml`,
> `Makefile`), `tests/{unit,integration,uat}`, `range_tools/*`, `scripts/*`,
> `terraform/tests/*.tftest.hcl`, and the P1–P4 APT-profile/scrub/dwell work.

---

## 0. Philosophy → this repo (honest mapping)

The brief describes the classic pyramid: **unit → integration → E2E**, each with policy-as-code
(80% coverage, a test per function, a test per API endpoint), fully CI-integrable. This repo is
**not** a typical web app — it is *Infrastructure-as-Code + provisioning + attack-generation +
detection-scoring*, whose "services" are **Elasticsearch (REST), Velociraptor (API), the
CrowdSentinel MCP server, and AWS (Terraform/SSM)**. The pyramid still applies cleanly, with two
honest adaptations called out up front:

1. **"API testing" = the Elasticsearch REST contract** (plus the VR API and MCP tools). The
   range exposes no bespoke web API of its own; the API surface the code depends on is ES
   `_search`/`_bulk`/`_count`/`_delete_by_query`/`_refresh`. That is what gets contract-tested.
2. **"E2E via Playwright" needs adaptation:** the SIEM has **no web UI** (single-node ES, *no
   Kibana* — see README). The "user" is the **operator** (`make up → attack → investigate →
   destroy`) and the **MCP investigator** (natural-language hunt over the CrowdSentinel MCP
   server). E2E is therefore driven by **boto3 + SSM + ES assertions** (the existing
   `test_e2e_detection.py` money-test), optionally with **Playwright only for the Velociraptor
   web GUI** (the one real browser surface). We do not pretend a button-click UI exists.

The good news: the repo **already has a 4-tier pyramid**. This design *hardens* it rather than
replacing it.

| Brief's layer | Exists today | Gap this design closes |
|---|---|---|
| Unit (per function, 80%, fail-fast, TDD) | `tests/unit/` (144 tests) | **no coverage measurement/enforcement** (`pytest-cov` not even installed); **47% baseline**; no "test-per-function" gate |
| Integration (service trust boundaries, deterministic req/resp, permitted protocols, API tests, log all exchanged data) | `terraform/tests/*.tftest.hcl` (mocked infra) only | **no local service integration** — ES-interaction code (`scrub` 29%, `evtx` 0%, `coverage` 61%, `ingest` 64%) is only exercised against a *real range*. **Testcontainers ES** is the missing layer |
| E2E (user perspective, live service, traces stored) | `tests/integration/test_e2e_detection.py` (gated AWS money-test) | narrow (one technique); **does not yet cover P1–P4** (profile selection, Windows profile, scrub-removes-rig, dwell timeline) |
| CI pre/post-deploy + standalone | `pr.yml` (free) + `integration.yml` (gated) | no coverage gate, no Testcontainers job, no single `make test-all` |

---

## 1. Baseline (measured 2026-07-18)

`pytest --cov=range_tools --cov=scripts` over the 144 unit tests:

```
range_tools/beats.py                100%   scripts/ingest_security_datasets.py  64%
range_tools/scenarios.py            100%   scripts/scrub_attack_telemetry.py    29%
range_tools/coverage.py              61%   scripts/stage_attack_dwell.py        74%
range_tools/__init__.py             100%   scripts/evtx_bulk_ingest.py           0%
                                           TOTAL                                 47%
```

**The 47% is not a unit-test failure — it is a structural signal:** every low number is
ES-interaction code (search/bulk/delete/refresh) that a *unit* test can only mock. The correct
fix is the **integration tier** (real ES via Testcontainers), which lifts `scrub`/`coverage`/
`ingest`/`evtx` toward completion without brittle mocking. Pure logic is already ~100%.

---

## 2. Tier 1 — Unit (pure logic; per-function; ratcheting to 80%)

**Principle:** every new *pure* function ships with a unit test asserting inputs/outputs and
fail-fast on invalid input, TDD (RED → GREEN → refactor). Unit tests never touch a network or ES.

**What's added:**

1. **`pytest-cov` as a dev dependency** + coverage config in `pyproject.toml`
   (`--cov=range_tools --cov=scripts`, `--cov-branch`).
2. **Coverage as policy-as-code — a *ratchet*, not a cliff.** `--cov-fail-under=<N>` where `N`
   starts at the current floor and only ever rises. A committed `.coverage-baseline` (per-module
   floors) makes CI fail if *any module* drops below its recorded floor — so no PR can regress
   coverage, and the global target climbs to **80%** as the integration tier lands. This is the
   "80% enforced as policy" the brief wants, introduced without a flag-day rewrite.
3. **Test-per-new-function gate** (`scripts/check_test_per_function.py`, run in CI): AST-walks
   `range_tools/` + `scripts/`, lists public (non-`_`) functions, and asserts each is *referenced*
   by a test in `tests/`. New public function with no test reference → CI fails. An allowlist file
   (`.testpolicy-allow`) covers deliberate exceptions (e.g. `main()` entrypoints exercised by E2E).
4. **`make test-unit`** — fast, offline, the TDD inner loop.

**TDD workflow (enforced by review + the gate):** write the failing test first, watch it fail,
implement minimally, watch it pass, refactor. The P1–P4 work already followed this (golden tests,
allowlist reject-cases, determinism tests) — the gate makes it non-optional going forward.

---

## 3. Tier 2 — Integration (service trust boundaries; **Testcontainers**)

**Principle:** validate the connections and trust boundaries *between* the range's code and its
services with **deterministic requests/responses over permitted protocols only**, against a
**real** dependency — not a mock. Two sub-layers:

### 3a. Local service integration — Testcontainers Elasticsearch (the big win)

A session-scoped **Testcontainers** fixture spins up a real single-node **Elasticsearch 8.x**
container locally (Docker; no AWS), mirroring the range's ES. Integration tests then exercise the
ES-interaction code end to end against it:

| Function under test | Contract asserted | Lifts coverage of |
|---|---|---|
| `evtx_bulk_ingest.ingest_file` / `bulk_index` / `ensure_index` | bulk index → `_count` returns the exact docs; mapping honoured; malformed doc rejected cleanly | `evtx` 0% → high |
| `ingest_security_datasets.*` (+ `--rebase-window`) | rebased `@timestamp` lands in `[T0−N, T0]`; idempotent re-ingest (stable `_id`) inserts 0 new | `ingest` 64% → high |
| `scrub_attack_telemetry.build_query` → `delete` / `count` / `residual_tells` | seed rig+genuine docs → scrub deletes ONLY rig (marker set), `residual_tells` returns 0 after, genuine `TECHNIQUE_KEEP` docs survive | `scrub` 29% → high |
| `coverage.query_hits` / `_es_search` / `measure` | a Sigma-compiled query returns the planted hit; window scoping; retry-on-transient | `coverage` 61% → high |
| **P4** `stage_attack_dwell` apply (reindex → `*-baseline-*`, delete originals) | backdated copies land in the baseline index; live originals deleted; **no doubling** (§5.4) | new |

**Trust boundaries + permitted protocols (asserted, not assumed):**
- ES is reached **only** over **HTTPS with basic auth** (never plaintext:9200 without creds) —
  a test asserts an unauthenticated request is refused and the code always sends credentials.
- Requests/responses are **deterministic**: seeded data → exact counts; the same query twice →
  the same result.
- **All data exchanged is logged**: the integration harness wraps the ES session to record every
  request (method, path, body) and response (status, body) to a per-test artifact
  (`.test-artifacts/<test>.http.jsonl`), satisfying "all data exchanged should be logged" and
  giving a forensic trail when a contract test fails.

### 3b. Infrastructure contract tests (already exist — folded in)

`terraform/tests/*.tftest.hcl` (mocked provider, `terraform test`) are the *infra* half of
integration: ingress locked to the operator `/32`, fail-closed CIDR, no open egress, SSM-only.
They stay in CI Tier 2 and are surfaced under `make test-integration` alongside the Testcontainers
suite.

### 3c. MCP / API contract (schema-level, offline)

The CrowdSentinel MCP server + `crowdsentinel hunt` CLI are the investigator API. Where they can
be driven without AWS (schema of a hunt request/response, error handling for a bad query, auth
env-var handling), add contract tests. The full MCP-over-live-ES path is E2E (Tier 3).

**`make test-integration`** runs 3a (Testcontainers) + 3b (terraform test) + 3c. Docker required;
**no AWS**. Runs in the free PR pipeline as a new CI job.

---

## 4. Tier 3 — E2E (operator + investigator perspective; live range)

**Principle:** from the user's perspective — `make up` → attack → telemetry lands → investigate →
`make destroy` — with traces stored correctly. Requires a live range, so this is the gated
`integration.yml` workflow (OIDC, `range` environment, required reviewer, always-destroy) and/or a
locally-up range. Infra + app engineers in tandem, exactly as the brief says.

**Driver stack (adapted to reality):** `boto3` (AWS/EC2/SSM state) + `SSM Run Command` (drive the
hosts) + `elasticsearch`/`requests` (assert telemetry) + `crowdsentinel` MCP/CLI (assert the
hunt). **Playwright only for the Velociraptor web GUI** (optional, the sole browser surface) —
login → run a collection → see the result → log off.

**E2E scenarios (extends the existing money-test to cover P1–P4):**

| # | User story | Assertion | Feature |
|---|---|---|---|
| E1 | Operator deploys | instances `running`, status `ok`, SSM-reachable; Beats/Sysmon/VR services active | infra |
| E2 | Operator runs `make attack` | `auditbeat-*`/`filebeat-*` populated; the money-test sentinel/technique detected | existing |
| E3 | Operator runs `make attack APT=apt29` | **only** apt29's techniques land (subset), in order; NON-apt29 techniques absent | **P1** |
| E4 | Operator runs `make attack-windows APT=fin7` | `winlogbeat-*` shows fin7's Windows techniques; PurpleSharp skipped (no purplesharp steps) | **P2/P2b** |
| E5 | Auto-scrub after attack | `residual_tells()` over the live indices returns **0** (incl. no `SysCacheSvc`) | **P3** |
| E6 | `make attack-campaign APT=apt41 DWELL=1` | timeline shows foothold ~21d back in `*-baseline-*`, burst live at T0, **no doubled** events | **P4** |
| E7 | Investigator hunts via MCP | `crowdsentinel hunt`/MCP returns the planted events + maps the technique | existing+ |
| E8 | Operator destroys | `make destroy` + `make cost-check` → **zero** billable resources | infra |

**`make test-e2e`** runs the live suite against an already-up range (env: instance IDs + ES pw),
skipping cleanly when absent (as `test_e2e_detection.py` already does).

---

## 5. Coverage & test-per-function policy-as-code

- **`.coverage-baseline`** (committed): per-module minimum coverage %. CI runs
  `pytest --cov ... --cov-fail-under` AND a ratchet check: no module below its baseline; the
  global floor only rises. Target trajectory: **47% now → 80%** as Tier-2 integration lands
  (the ES-interaction modules are the ones that jump).
- **`scripts/check_test_per_function.py`**: fails CI if a public function in `range_tools/` or
  `scripts/` has no test reference. Keeps "every new function has a unit test" honest.
- Both are **policy-as-code**: versioned, reviewable, enforced in `pr.yml`.

---

## 6. CI integration (pre-deploy, post-deploy, standalone)

```
pr.yml  (pre-deploy, free, every PR/push)
  ├─ Tier 1 static      (fmt, tflint, trivy/checkov, KICS, detect-secrets, gitleaks, PSSA)  [exists]
  ├─ Tier 1 unit        pytest tests/unit  + COVERAGE GATE + test-per-function gate          [+gates]
  └─ Tier 2 integration pytest tests/integration -m integration  (Testcontainers ES)         [NEW job]
                        + terraform test  (mocked infra)                                      [exists]

integration.yml  (post-deploy, gated: OIDC + `range` env + typed confirm)
  └─ Tier 3 E2E         make up → E2E suite (E1–E8, incl. P1–P4) → ALWAYS make destroy        [extend]

standalone
  └─ make test-all      = test-unit + test-integration (+ test-e2e if a range env is present)
```

Pre-deployment = Tiers 1–2 (no AWS) block the merge. Post-deployment = Tier 3 proves the deployed
range behaves. `make test-all` is the self-sufficient any-time trigger.

---

## 7. Makefile targets (new)

```
test-unit          pytest tests/unit -m 'unit or not integration'      # fast, offline
test-integration   pytest tests/integration -m integration + tf test   # Testcontainers ES + infra
test-e2e           pytest tests/integration -m e2e                      # live range (skips if absent)
test-cov           pytest --cov ... --cov-report=term-missing --cov-fail-under
test-policy        python scripts/check_test_per_function.py            # test-per-function gate
test-all           test-unit + test-integration (+ test-e2e if env)     # standalone full run
```

`pytest` markers `unit` / `integration` / `e2e` registered in `pyproject.toml`; tests are tagged so
each tier can run in isolation.

---

## 8. P1–P4 live-test matrix (run when the range is up)

The offline tiers already regression-guard P1–P4's *pure* logic (byte-identical generators,
selector subset/order, override allowlist, scrub markers, dwell determinism — 144 unit tests). The
**live** run (Tier 3, when `make up` is done) additionally proves, against real telemetry:

- **P1** `make attack APT=apt29` → ES holds apt29's technique subset only (E3).
- **P2** `make attack-windows APT=fin7` → `winlogbeat-*` holds fin7's Windows techniques; apt41
  Windows leg (fodhelper) fires; PurpleSharp skipped when a profile declares none (E4).
- **P3** post-attack `residual_tells()` = 0, including the `SysCacheSvc` binary (E5).
- **P3-cont** apt41 cross-platform scores per-host in `make coverage` (E3+E4 + coverage report).
- **P4** `DWELL=1` → baseline index has backdated foothold slice, burst live, no doubling (E6).

These become permanent E2E cases so the features never silently regress.

---

## 9. Phased rollout

| Phase | Deliverable | Needs |
|---|---|---|
| **T-A** (now) | `pytest-cov` + coverage config + `.coverage-baseline` ratchet; markers; `make test-{unit,cov,policy,all}`; `check_test_per_function.py`; CI coverage+policy gates | offline |
| **T-B** (now) | Testcontainers ES harness (`tests/integration/conftest.py`) + the request/response logger; first integration tests for `evtx`/`scrub`/`coverage`/`ingest`; `make test-integration`; CI integration job | Docker |
| **T-C** (now) | P4 dwell-apply integration test against Testcontainers ES (reindex + delete-originals) | Docker |
| **T-D** (range up) | E2E cases E3–E6 (P1–P4) added to `integration.yml`; live P1–P4 verification | `make up` |
| **T-E** | optional Playwright Velociraptor-GUI E2E; MCP hunt contract tests | range + VR |

**T-A/T-B/T-C are buildable now** (offline/Docker). **T-D/T-E run when the range is up.**

---

## 10. Non-goals / honest limits

- No button-click web-UI E2E — the SIEM has no such UI (adapted to SSM/ES/MCP + optional VR-GUI).
- Testcontainers ES ≠ the range's exact hardened ES (TLS/x-pack tuning differs) — it validates the
  code's ES *contract*, not the range's production ES config (that's Tier 3's job).
- The live tiers cost AWS and need a range; they stay gated and always-destroy.
