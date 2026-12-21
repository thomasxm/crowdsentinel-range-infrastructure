# Baseline & Timeline Spread — making the range's telemetry look real

**Date:** 2026-07-05
**Status:** Proposed
**Problem:** The SIEM digest reads as synthetic — all events land in one ~90-minute
burst ending "moments ago," with no history behind it. Real environments have months
of boring baseline, a low-and-slow foothold, then a hands-on-keyboard burst.

---

## 1. Why it looks fake

Everything currently in `auditbeat-*` / `winlogbeat-*` is the **live attack**:
`make attack` / `make attack-windows` fire ART/PurpleSharp, Beats stream the events,
and `@timestamp = wall-clock at execution`. So the whole intrusion clusters in one
window ending now. There is:

- no **baseline** to sit on top of,
- no **dwell time** inside the intrusion itself.

Sample digest that triggered this plan:

```
Linux ip-10-50-1-133 (auditbeat): 3,310 events in a tight 93-minute burst,
  15:39–17:13 UTC — ending moments ago.
Windows EC2AMAZ-AAF8OG0 (winlogbeat): 8,923 events, 07-02 → 07-05 17:12 UTC.
```

## 2. The key insight — add depth, don't smear

Spreading the attack burst across months is **also** fake — real malicious bursts are
bursty. What real data has is depth in three layers:

1. **Baseline** — weeks/months of benign noise (logons, cron, updates, web) up to now.
2. **Foothold / dwell** — sparse malicious beacons at T-21d / T-14d / T-7d
   (initial access → periodic C2).
3. **Incident** — the live hands-on-keyboard burst in the last ~2h (keep as-is).

Result: "quiet foothold three weeks ago → escalation today" — huntable (dwell time is
real signal), not spread for spread's sake.

## 3. Traps to design around

- **Data streams can't be backdated in place.** Live data is in `.ds-auditbeat-*` /
  `.ds-winlogbeat-*`; `@timestamp` is the data-stream partition key, so
  `update_by_query` on it is rejected. Backdated/synthetic events go to a **normal
  index** (e.g. `auditbeat-baseline-*`) that still matches the `auditbeat-*` pattern
  the MCP profiles.
- **Spread data + narrow query windows = "0 hits where there should be hits."** Hunts
  ran `timeframe_minutes=240/5760`; `coverage.sh` keys off `.runs/attack-*.json`'s
  window. Spread events over 60 days with a 4-hour hunt window and the history is
  invisible — the exact false-negative we already fixed. **Window and data move
  together.**
- **Determinism.** The ingester uses `sha256`-derived `_id` for idempotent re-ingest.
  The timestamp rebase must be a **pure function of a stable per-event key + the
  window**, not `random()`, or every re-run reshuffles the timeline and breaks
  idempotency.

## 4. Plan — tiered, cheapest-first

### Tier 1 — rebase ingested datasets into a window (MVP)
Mordor/EVTX corpora are **real** telemetry with 2020 timestamps. Add
`--rebase-window DAYS` to `scripts/ingest_security_datasets.py` that maps each event's
`@timestamp` into `[T0 − DAYS, T0]` via a seeded hash (deterministic), with per-dataset
offsets so different techniques land on different days. `T0` = anchor from
`.runs/attack-*.json`. Turns "burst + nothing" into "months of spread, real events"
with the least new code.

### Tier 2 — synthetic benign baseline generator
New `scripts/generate_baseline.py` writing sparse **normal** events (logons,
cron/scheduled-task, package updates, web/process) to `auditbeat-baseline-*` /
`winlogbeat-baseline-*`, with a **diurnal + weekday + business-hours** distribution
(not uniform random). Makes the live burst read as an anomaly on top of noise.

### Tier 3 — give the live attack dwell time (polish, out of current scope)
Post-attack, reindex a copy of the burst into a normal index with staged phases
(initial access T-21d, beacons T-14/-7d, escalation + exfil now) instead of one
93-min mash.

## 5. Distribution model (shared by all tiers)

Seeded, reproducible, shaped like real traffic:

- weekday > weekend, business-hours diurnal peak,
- occasional quiet gaps,
- sparse baseline density, dense burst at the anchor,
- seed = `sha256(dataset|event_index)` → re-runs byte-identical.

Unit-testable offline (pure Python, no AWS).

## 6. Cross-cutting must-dos

- Widen `coverage.sh` / `.runs/attack-*.json` window to span `[T0 − DAYS, T0]` (or add
  a `baseline` manifest) so hunts see the spread.
- Rewrite `@timestamp` only; leave `event.ingested = now` (realistic — historical logs
  backfilled now).
- New indices match `*-baseline-*` → `auditbeat-*` / `winlogbeat-*` patterns and die
  with the range (stays ephemeral — no standing artifacts).
- Validate parse/ingest logic in a local `ubuntu:22.04` / local-ES container **before**
  any cloud ingest (per project rule).

## 7. Effort (focused implementation + tests)

| Tier | Implementation | Tests | Local + live verify | Total |
|------|----------------|-------|---------------------|-------|
| **T1** | rebase fn + wiring + window plumbing | determinism/bounds/idempotency | container + live re-profile | **~2–3h** |
| **T2** | Linux + Windows benign templates + mappings (reuses T1 distribution) | field validity + shape + distribution | container + live + realism tuning | **~4–6h** |

**T1 + T2 sequentially ≈ ~1 day.** T2 inherits T1's distribution + window plumbing, so
it's cheaper done second.

**Estimate caveats:** (1) live-range round-trips (ingest → tunnel → re-profile) are the
main wobble — every cycle is real wall-clock. (2) T2's "looks real *and* doesn't falsely
trip detections" pass is inherently iterative.

## 8. Recommendation

Ship **Tier 1** first — it kills the "narrow and fake" digest with real events and the
least code, and it settles the window + determinism plumbing that T2 reuses.
