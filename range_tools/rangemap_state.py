"""Range map state: what was last seen on every box, its plants' history, and the timeline.

RangeMap is fed by the collectors (passed in, so tests can fake them) and read by the dashboard
server. A box's health comes from its heartbeat session (rangemap_watch) once it reports in, and
from polling (docker inspect, EC2 and SSM) before that. History is kept per box incarnation
(container or EC2 instance id), so a rebuilt box starts again from "not planted" instead of
inheriting the old box's fixes. History and the timeline are written under .runs/rangemap/ so a
restart keeps them.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from pathlib import Path

from range_tools import rangemap as rm
from range_tools import rangemap_collect as rc
from range_tools import rangemap_posture as rpo
from range_tools import rangemap_probe as rp
from range_tools import rangemap_watch as rw

HEALTH_INTERVAL = {"docker": 5.0, "ssm": 15.0}
AWS_FAST = 3.0  # seconds between EC2/SSM reads while an AWS box is starting, stopping or setting up
PROBE_INTERVAL = {
    "docker": float(rw.PROBE_SECONDS),
    "ssm": 60.0,
}  # when no heartbeat session checks the plants (the local box: as often as a session would)
POSTURE_INTERVAL = 60.0
EVENTS_KEPT = 200


class RangeMap:
    """The dashboard's model; every public method is safe to call from several threads."""

    def __init__(self, inventory: dict, runs_dir: Path, region: str | None = None, aws: bool = True,
                 clock: Callable[[], float] = time.time, collectors: dict | None = None,
                 posture: bool = True, watcher: rw.Watcher | None = None) -> None:  # fmt: skip
        self.inventory = inventory
        self.boxes = {b["id"]: b for b in inventory["boxes"]}
        self.region, self.aws, self.clock, self.posture = region, aws, clock, posture
        self.watcher = watcher
        if watcher is not None:
            watcher.on_probe = self.record_session_probe
        self._argv: dict[
            tuple[str, str], list[str] | None
        ] = {}  # (box, incarnation) -> its session command
        self._write_lock = threading.RLock()  # _store_probe holds it around _write_json
        self.io = {"docker_observe": rc.docker_observe, "aws_discover": rc.aws_discover,
                   "probe_docker": rc.probe_docker, "probe_ssm": rc.probe_ssm,
                   "posture_findings": rpo.fetch_findings, **(collectors or {})}  # fmt: skip
        self._posture: dict[str, dict] = {}
        self.runs_dir = Path(runs_dir)
        self._lock = threading.Lock()
        self._events_lock = threading.Lock()
        self._obs: dict[str, dict] = {}
        self._errors: dict[str, str] = {}
        self._probes: dict[str, dict] = {}
        self._session_answers: dict[
            str, str
        ] = {}  # each box's last plant check answers from its session
        self._history: dict[str, dict[str, str]] = self._read_json("history.json", {})
        self._events: list[dict] = self._read_events()
        self._recheck: set[str] = set()
        self._aws_at = 0.0
        self._last_boxes: list[dict] = []
        self._stopping = False  # set when the map shuts down: no more timeline events

    # ── observing ──────────────────────────────────────────────────────────────────────────
    def refresh_health(self) -> None:
        """Look at every box once (Docker each call; AWS every AWS_FAST seconds while a box is
        changing, else every HEALTH_INTERVAL['ssm']), then open or close heartbeat sessions."""
        now = self.clock()
        observed, errors = {}, {}
        for box in self.boxes.values():
            if box.get("docker"):
                try:
                    observed[box["id"]] = self.io["docker_observe"](box["docker"], now)
                except rc.CollectError as exc:
                    errors[box["id"]] = str(exc)
        if self.aws and now - self._aws_at >= self._aws_interval(now):
            observed_aws, aws_error = self._observe_aws(now)
            observed.update(observed_aws)
            errors.update(
                {b: aws_error for b in self._aws_boxes()} if aws_error else {}
            )
        with self._lock:
            self._obs = {**self._obs, **observed}
            self._errors = {
                **{k: v for k, v in self._errors.items() if k not in observed},
                **errors,
            }
        if self.watcher is not None:
            self.watcher.sync(self._watch_targets())
        self._record_events()

    def _aws_interval(self, now: float) -> float:
        """AWS_FAST while an AWS box is launching, stopping, setting up or late; slower when not."""
        with self._lock:
            changing = any(
                self._obs.get(b, {}).get("ec2_state") in ("pending", "stopping")
                or self._health(b, now) in ("provisioning", "late")
                for b in self._aws_boxes()
            )
        return AWS_FAST if changing else HEALTH_INTERVAL["ssm"]

    def _watch_targets(self) -> dict[str, list[str]]:
        """The heartbeat session each running box should have: the container is running, or the
        EC2 instance is running and its SSM agent is online (a session needs the agent)."""
        wanted = {}
        with self._lock:
            observations = dict(self._obs)
        for bid, box in self.boxes.items():
            obs = observations.get(bid, {})
            ready = obs.get("running") and (
                box.get("docker") or (self.aws and obs.get("agent_online"))
            )
            if not ready or not obs.get("instance_id"):
                continue
            key = (bid, obs["instance_id"])
            if key not in self._argv:
                plants = rm.plants_for_box(self.inventory, box)
                self._argv = {
                    **self._argv,
                    key: rw.watch_argv(box, obs, plants, self.region),
                }
            if self._argv[key] is not None:
                wanted[bid] = self._argv[key]
        return wanted

    def _observe_aws(self, now: float) -> tuple[dict, str | None]:
        self._aws_at = now
        try:
            ec2, pings = self.io["aws_discover"](self.region)
        except rc.CollectError as exc:
            return {}, str(exc)
        observed = {}
        for bid in self._aws_boxes():
            instance = ec2.get(self.boxes[bid]["role"])
            ping = pings.get(instance["instance_id"]) if instance else None
            observed[bid] = rc.aws_observation(instance, ping, now)
        return observed, None

    def _aws_boxes(self) -> list[str]:
        return [
            b
            for b, box in self.boxes.items()
            if box.get("role") and not box.get("docker")
        ]

    # ── probing ────────────────────────────────────────────────────────────────────────────
    def due_probes(self) -> list[str]:
        """Boxes up (or late) with plants whose probe is due, or that someone asked to re-check.
        A box whose heartbeat session checks its plants needs no other probe, unless asked."""
        now = self.clock()
        due = []
        with self._lock:
            for bid, box in self.boxes.items():
                state = self._health(bid, now)
                if state not in ("up", "late") or not rm.plants_for_box(
                    self.inventory, box
                ):
                    continue
                last = self._probes.get(bid, {}).get("probed_at")
                probe = self._probes.get(
                    bid, {}
                )  # an error stored since: Run Command tries again, unless the box is busy
                by_session = self.watcher is not None and (
                    self.watcher.deferring(bid, now)
                    or (self.watcher.probing(bid, now) and not probe.get("error"))
                )
                if bid in self._recheck or (not by_session and (
                        last is None or now - last >= PROBE_INTERVAL[_transport(box)])):  # fmt: skip
                    due.append(bid)
            self._recheck -= set(due)
        return due

    def request_probe(self, box_id: str) -> bool:
        """Ask for a probe of this box on the next round; False for a box the map does not know."""
        if box_id not in self.boxes:
            return False
        with self._lock:
            self._recheck = {*self._recheck, box_id}
        return True

    def probe_box(self, box_id: str) -> None:
        """Run the box's probe and record each plant's state (errors are recorded, not raised)."""
        box, plants = (
            self.boxes[box_id],
            rm.plants_for_box(self.inventory, self.boxes[box_id]),
        )
        obs = self._obs.get(box_id, {})
        try:
            output = self._run_probe(box, obs, plants)
            parsed, error = rp.parse_probe_output(output), None
        except rc.CollectError as exc:
            parsed, error = {}, str(exc)
        self._store_probe(box_id, parsed, error, self.clock())

    def record_session_probe(self, box_id: str, output: str | None, at: float) -> None:
        """The plant check's answers from the box's heartbeat session; None: unchanged since the
        last answers it sent (only the time of the check moves on). When a probe of the map's own
        failed since, the session's last answers stand again and the error goes."""
        if box_id not in self.boxes:
            return
        if output is not None:
            with self._lock:
                self._session_answers = {**self._session_answers, box_id: output}
            self._store_probe(box_id, rp.parse_probe_output(output), None, at)
            return
        with self._lock:
            probe = self._probes.get(box_id)
            answers = self._session_answers.get(box_id)
            if probe is not None and not probe.get("error"):
                self._probes = {**self._probes, box_id: {**probe, "probed_at": at}}
                return
        if answers is not None:
            self._store_probe(box_id, rp.parse_probe_output(answers), None, at)

    def _store_probe(
        self, box_id: str, parsed: dict, error: str | None, at: float
    ) -> None:
        plants = rm.plants_for_box(self.inventory, self.boxes[box_id])
        incarnation = f"{box_id}:{self._obs.get(box_id, {}).get('instance_id', '')}"
        with self._write_lock:  # updates reach the file in the order they were made
            with self._lock:
                history = dict(self._history.get(incarnation, {}))
                views = [self._plant_view(p, parsed, history) for p in plants]
                self._history = {**self._history, incarnation: history}
                self._probes = {
                    **self._probes,
                    box_id: {"probed_at": at, "error": error, "plants": views},
                }
                snapshot = dict(self._history)
            self._write_json("history.json", snapshot)
        self._record_events()

    def _run_probe(self, box: dict, obs: dict, plants: list[dict]) -> str:
        if box["os"] == "linux":
            script = rp.render_linux_probe(plants)
        else:
            script = rp.render_windows_probe(plants)
        if box.get("docker"):
            return self.io["probe_docker"](box["docker"], script)
        return self.io["probe_ssm"](self.region, obs["instance_id"], box["os"], script)

    @staticmethod
    def _plant_view(plant: dict, parsed: dict, history: dict[str, str]) -> dict:
        """The plant as the map shows it; records its state in `history` (this probe's working copy)
        once it has been seen weak, so later fixes count and a return reads as regressed."""
        raw = rm.plant_state(rp.plant_results(plant, parsed))
        previous = history.get(plant["id"])
        state = rm.resolve_state(raw, plant["id"] in history, previous)
        if state != "unknown" and (plant["id"] in history or raw in rm.WEAK_STATES):
            history[plant["id"]] = state
        answers = parsed.get(plant["id"], {})
        artefacts = [{"kind": a["kind"], "label": rp.artefact_label(a), **answers.get(i, {"exists": None, "weak": None, "detail": "no answer"})}
                     for i, a in enumerate(plant["artefacts"])]  # fmt: skip
        return {"id": plant["id"], "title": plant["title"], "category": plant.get("category", ""),
                "technique": plant.get("technique"), "state": state, "last_known": previous, "artefacts": artefacts}  # fmt: skip

    # ── reading ────────────────────────────────────────────────────────────────────────────
    def snapshot(self) -> dict:
        """Everything the page shows: boxes with their plants, totals, the latest events."""
        now = self.clock()
        with self._lock:
            boxes = [self._box_view(bid, now) for bid in self.boxes]
            events = list(self._events[-100:])
        return {
            "generated_at": now,
            "boxes": boxes,
            "totals": rm.summarise(boxes),
            "events": events[::-1],
        }

    def _health(self, box_id: str, now: float) -> str:
        obs = self._obs.get(box_id)
        if obs is None:
            return "unknown"
        interval = HEALTH_INTERVAL[_transport(self.boxes[box_id])]
        return rm.box_health(obs, now, interval, self._beat(box_id))

    def _beat(self, box_id: str) -> dict | None:
        """The box's heartbeat session state (None: the map does not watch this box)."""
        return self.watcher.state(box_id) if self.watcher is not None else None

    def _box_view(self, box_id: str, now: float) -> dict:
        box, obs, probe = (
            self.boxes[box_id],
            self._obs.get(box_id, {}),
            self._probes.get(box_id, {}),
        )
        state = self._health(box_id, now)
        stale = state not in ("up", "late") or probe.get("error")
        plants = [({**p, "state": "unknown", "last_known": p["state"]} if stale and p["state"] != "unknown" else p)
                  for p in probe.get("plants", [])]  # fmt: skip
        if not plants:
            plants = [{"id": p["id"], "title": p["title"], "category": p.get("category", ""), "technique": p.get("technique"),
                       "state": "unknown", "last_known": None, "artefacts": []} for p in rm.plants_for_box(self.inventory, box)]  # fmt: skip
        posture = self._posture.get(box_id, {})
        plants = [
            {**p, "posture": posture.get("plants", {}).get(p["id"])} for p in plants
        ]
        error = self._errors.get(box_id)
        if not self.aws and _transport(box) == "ssm":
            error = "AWS checks are off (--no-aws)"
        beat = (self.watcher.state(box_id) if self.watcher is not None else None) or {}
        return {**{k: box.get(k) for k in ("id", "label", "zone", "os", "platform")}, "transport": _transport(box),
                "state": state, "error": error or _session_trouble(beat, state), "probe_error": probe.get("error"),
                **{k: obs.get(k) for k in ("ip", "address", "instance_id", "launched_at")},
                "checked_at": beat.get("beat_at") or obs.get("checked_at"), "beat_at": beat.get("beat_at"),
                "setup_detail": beat.get("detail") if state == "failed" else None, "watch_note": beat.get("note"),
                # kept across sessions (rangemap_watch): a session ending is no timeline event
                "probe_deferred": bool(beat.get("deferred")), "probed_at": probe.get("probed_at"),
                "posture_read_at": posture.get("read_at"),
                "posture_error": posture.get("error"), "plants": plants}  # fmt: skip

    # ── posture ────────────────────────────────────────────────────────────────────────────
    def due_posture(self) -> list[str]:
        """Boxes up (or late) with plants whose posture findings are due to be read again."""
        if not self.posture:
            return []
        now = self.clock()
        with self._lock:
            return [bid for bid, box in self.boxes.items()
                    if self._health(bid, now) in ("up", "late") and rm.plants_for_box(self.inventory, box)
                    and now - self._posture.get(bid, {}).get("read_at", 0.0) >= POSTURE_INTERVAL]  # fmt: skip

    def refresh_posture(self, box_id: str) -> None:
        """Read what posture says about this box and match it to its plants (errors are recorded).
        Only findings last seen since the box started count: an older box's say nothing of this one."""
        box = self.boxes[box_id]
        since = self._obs.get(box_id, {}).get("launched_at")
        try:
            findings, error = (
                self.io["posture_findings"](box.get("posture_host") or box_id),
                None,
            )
        except rc.CollectError as exc:
            findings, error = [], str(exc)
        matched = {
            p["id"]: rpo.plant_posture(p, findings, since)
            for p in rm.plants_for_box(self.inventory, box)
        }
        with self._lock:
            self._posture = {**self._posture, box_id: {"read_at": self.clock(), "error": error,
                                                       "plants": {} if error else matched}}  # fmt: skip

    # ── timeline and files ─────────────────────────────────────────────────────────────────
    def stop(self) -> None:
        """The map is shutting down: its sessions end, so boxes would look late; record nothing more."""
        self._stopping = True

    def _record_events(self) -> None:
        if self._stopping:
            return
        with (
            self._events_lock
        ):  # one diff at a time, or two threads would record one change twice
            boxes = self.snapshot()["boxes"]
            new = rm.diff_events(self._last_boxes, boxes, self.clock())
            self._last_boxes = boxes
            if not new:
                return
            with self._lock:
                self._events = (self._events + new)[-EVENTS_KEPT:]
            self.runs_dir.mkdir(parents=True, exist_ok=True)
            with (self.runs_dir / "events.jsonl").open("a", encoding="utf-8") as fh:
                fh.writelines(json.dumps(e) + "\n" for e in new)

    def _read_events(self) -> list[dict]:
        path = self.runs_dir / "events.jsonl"
        if not path.exists():
            return []
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[
            -EVENTS_KEPT:
        ]
        return [e for e in map(_event_or_none, lines) if e is not None]

    def _read_json(self, name: str, default: dict) -> dict:
        path = self.runs_dir / name
        return (
            json.loads(path.read_text(encoding="utf-8")) if path.exists() else default
        )

    def _write_json(self, name: str, data: dict) -> None:
        with self._write_lock:  # probes and sessions write from several threads
            self.runs_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.runs_dir / f".{name}.tmp"
            tmp.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
            tmp.replace(self.runs_dir / name)


def _event_or_none(line: str) -> dict | None:
    """One timeline line; None for a blank or damaged one (a crash mid-write must not stop the map)."""
    try:
        event = json.loads(line)
    except ValueError:
        return None
    return event if isinstance(event, dict) else None


def _transport(box: dict) -> str:
    return "docker" if box.get("docker") else "ssm"


def _session_trouble(beat: dict, state: str) -> str | None:
    """Why a running box has no heartbeat, for the drawer (None while it reports in)."""
    if (
        not beat
        or state in ("not_deployed", "unknown")
        or beat.get("open")
        and beat.get("beat_at")
    ):
        return None
    if beat.get("message") and not beat.get("open"):
        return f"Heartbeat session ended: {beat['message']}. Reconnecting."
    return None
