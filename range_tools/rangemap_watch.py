"""Range map heartbeats: one long-lived session per box that reports in every two seconds.

This is how a C2 framework tracks its implants, applied to the range. A small loop on each box
(provisioning/rangemap/watch.sh or watch.ps1) prints a heartbeat line every two seconds with the
box's setup state (its own ready or error.txt file), and, where it can read the plants, the plant
check's answers whenever they change. The map holds the session open and reads the lines as they
arrive, so a box that stops answering shows within seconds, and "ready" means the box's setup said
so. The local box's session is `docker exec`; an AWS box's is an SSM Session Manager session
(SESSION_DOCUMENTS), which costs nothing extra on EC2.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

from range_tools import rangemap_probe as rp

WATCH_DIR = Path(__file__).resolve().parent.parent / "provisioning" / "rangemap"
LOG = logging.getLogger("range-map")
BACKSLASH_TOKEN, QUOTE_TOKEN = (
    "~rmB~",
    "~rmQ~",
)  # stand-ins while the Windows plant check travels
# Linux: an interactive command session. Lines arrive as they are printed, and the loop gets a
# hangup the moment the session ends. Windows: non-interactive, because a Windows console session
# redraws its output.
SESSION_DOCUMENTS = {
    "windows": "AWS-StartNonInteractiveCommand",
    "unix": "AWS-StartInteractiveCommand",
}
# Where each kind of box's setup writes ready or error.txt (Windows: a folder under %ProgramData%).
READY_DIRS = {
    ("linux", "posture"): "/var/lib/posture-target",
    ("linux", "local"): "/var/lib/posture-target",
    ("linux", "range"): "/var/lib/crowdsentinel-range",
    ("windows", "posture"): "posture-target",
    ("windows", "range"): "crowdsentinel-range",
}
RECONNECT_AFTER = (
    2.0,
    4.0,
    8.0,
    16.0,
    30.0,
)  # pause before each retry of a session that never beat
PROBE_SECONDS = 60  # between a session's plant checks
CHECK_MAX = 300  # a Linux check running longer is stopped and answers nothing that time
BUSY_MAX = (
    600  # longest a Linux plant check waits for a busy box (seconds since the last)
)
LOAD_EVERY = 10  # seconds between a Linux heartbeat's readings of the box's load
LOADAVG = "/proc/loadavg"  # where a Linux box's heartbeat reads its load
BUSY_NOTE = "busy: plant check deferred"  # watch.sh's notes, word for word
RESUMED_NOTE = "plant check resumed"
# seconds a session's last answers (or its resuming) stand in for a Run Command probe: the next
# answers come at most PROBE_SECONDS later, plus the time a check may take
PROBE_FRESH = float(PROBE_SECONDS + CHECK_MAX)
UNIX_TIMING = {"probe_seconds": PROBE_SECONDS, "check_max": CHECK_MAX, "busy_max": BUSY_MAX,
               "load_every": LOAD_EVERY, "loadavg": LOADAVG}  # fmt: skip
TIMING_PATH = re.compile(r"/[A-Za-z0-9._/-]{1,200}")
STALL_AFTER = 30.0  # a session open this long without a line (a hung client, a dead link) is restarted
# a new session says the box is still busy on its first heartbeat; until then, and no longer, the
# earlier session's hold stands (one that never says so may never check: not root, no bash)
DEFER_GRACE = STALL_AFTER
PROBE_MAX_LINES = 2000
PROBE_MAX_CHARS = 512_000  # a plant check's answers, at most (they are about 5 KB)
MAX_LINE = 4096  # characters kept of any one line from a box
SESSION_ID = re.compile(r"[A-Za-z0-9._@-]{1,128}")
MESSAGE_LEN = 200

Handler = Callable[[str, str, "str | None"], None]


# ── what runs on the box ──────────────────────────────────────────────────────────────────────
def unix_timing(timing: dict | None = None) -> dict[str, str]:
    """UNIX_TIMING with `timing`'s values in its place (tests shorten them), checked: they go into
    the script between single quotes, so whole seconds of at least 1 and a plain absolute path."""
    merged = {**UNIX_TIMING, **(timing or {})}
    unknown = sorted(set(merged) - set(UNIX_TIMING))
    if unknown:
        raise ValueError(f"unknown heartbeat timing: {', '.join(unknown)}")
    for key in ("probe_seconds", "check_max", "busy_max", "load_every"):
        value = merged[key]
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(
                f"heartbeat timing {key} must be whole seconds, at least 1"
            )
    if not isinstance(merged["loadavg"], str) or not TIMING_PATH.fullmatch(
        merged["loadavg"]
    ):
        raise ValueError(
            "heartbeat timing loadavg must be an absolute path of plain characters"
        )
    return {key: str(value) for key, value in merged.items()}


def render_unix_watch(
    ready_dir: str, plants: list[dict], stdin: bool, timing: dict | None = None
) -> str:
    """watch.sh for a Linux box, with its plant check when it has plants. `stdin`: the
    map holds the loop's stdin open (docker exec -i), so the loop can tell when the map has gone.
    `timing`: values in place of UNIX_TIMING's (tests)."""
    text = (WATCH_DIR / "watch.sh").read_text(encoding="utf-8")
    probe = rp.render_linux_probe(plants) if plants else ""
    tuned = unix_timing(timing)
    return (
        text.replace("__RANGEMAP_READY_DIR__", ready_dir)
        .replace("__RANGEMAP_HAS_PROBE__", "1" if plants else "0")
        .replace("__RANGEMAP_STDIN__", "1" if stdin else "0")
        .replace("__RANGEMAP_PROBE_SECONDS__", tuned["probe_seconds"])
        .replace("__RANGEMAP_CHECK_MAX__", tuned["check_max"])
        .replace("__RANGEMAP_BUSY_MAX__", tuned["busy_max"])
        .replace("__RANGEMAP_LOAD_EVERY__", tuned["load_every"])
        .replace("__RANGEMAP_LOADAVG__", tuned["loadavg"])
        .replace("__RANGEMAP_PROBE__", probe)  # last: nothing in the check is replaced
    )


def render_windows_watch(ready_dir: str, plants: list[dict]) -> str:
    """watch.ps1 for a Windows box, with its plant check when it has plants. The result holds no
    double quote and no backslash (see windows_command): the check travels as a single-quoted
    string with those two characters swapped for tokens, and PowerShell swaps them back."""
    text = (WATCH_DIR / "watch.ps1").read_text(encoding="utf-8")
    block = ""
    if plants:
        probe = rp.render_windows_probe(plants)
        if BACKSLASH_TOKEN in probe or QUOTE_TOKEN in probe:
            raise ValueError("the Windows probe holds a token the map uses to carry it")
        carried = (
            probe.replace("\\", BACKSLASH_TOKEN)
            .replace('"', QUOTE_TOKEN)
            .replace("'", "''")
        )
        block = (
            f"$RmProbe = [scriptblock]::Create(('{carried}').Replace('{BACKSLASH_TOKEN}', [string][char]92)"
            f".Replace('{QUOTE_TOKEN}', [string][char]34))"
        )
    script = (
        text.replace("__RANGEMAP_READY_DIR__", ready_dir)
        .replace("__RANGEMAP_PROBE_SECONDS__", str(PROBE_SECONDS))
        .replace(
            "# __RANGEMAP_PROBE_BLOCK__", block
        )  # last: nothing in the check is replaced
    )
    if '"' in script or "\\" in script:
        raise ValueError(
            "the Windows heartbeat must hold no double quote and no backslash"
        )
    return script


def windows_command(script: str) -> str:
    """The session command for powershell.exe. SSM agents split it differently (3.3.4851 with
    shlex rules, 3.3.5700 with Windows rules); a script with no double quote and no backslash in
    one pair of double quotes comes through both unchanged."""
    return f'-NoProfile -NonInteractive -Command "{script}"'


def watch_argv(
    box: dict,
    obs: dict,
    plants: list[dict],
    region: str | None,
    timing: dict | None = None,
) -> list[str] | None:
    """The command that opens this box's heartbeat session (None: the map has no ready file for it).
    `timing`: a Linux heartbeat's timing in place of UNIX_TIMING's (tests)."""
    ready_dir = READY_DIRS.get((box["os"], box.get("zone", "")))
    if ready_dir is None:
        return None
    if box["os"] == "windows":
        command = windows_command(render_windows_watch(ready_dir, plants))
    else:
        launch = (WATCH_DIR / "launch.sh").read_text(encoding="utf-8")
        docker = bool(box.get("docker"))
        args = ["sh", "-c", launch, "rangemap-watch", render_unix_watch(ready_dir, plants, stdin=docker, timing=timing),
                "1" if plants else "0"]  # fmt: skip
        if docker:
            return ["docker", "exec", "-i", box["docker"], *args]
        command = shlex.join(
            args
        )  # the agent runs it with sh -c: quoted words, the same argv
    windows = box["os"] == "windows"
    params = {"command": [command]}
    if windows:  # read from the output pipe as it is written; by default the agent sends the output
        params = {
            **params,
            "separateOutputStream": ["true"],
        }  # file only when the command ends
    return ["aws", *(["--region", region] if region else []), "ssm", "start-session",
            "--target", obs["instance_id"], "--document-name", SESSION_DOCUMENTS["windows" if windows else "unix"],
            "--parameters", json.dumps(params)]  # fmt: skip


# ── one session ───────────────────────────────────────────────────────────────────────────────
class Session:
    """A running heartbeat command; every line it prints goes to `handler` as (box, kind, value)."""

    def __init__(self, box_id: str, argv: list[str], handler: Handler) -> None:
        self.box_id, self.argv, self._handler = box_id, argv, handler
        self._session_id_expected = (
            bool(argv) and Path(argv[0]).name == "aws"
        )  # only the AWS client prints one
        self._proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, text=True, errors="replace",
                                      start_new_session=True)  # fmt: skip
        self._thread = threading.Thread(
            target=self._read, name=f"watch-{box_id}", daemon=True
        )
        self._thread.start()

    def alive(self) -> bool:
        return self._proc.poll() is None

    def stop(self) -> None:
        """End the command and everything it started (its own process group)."""
        if self.alive():
            _signal_group(self._proc.pid, signal.SIGTERM)
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                _signal_group(self._proc.pid, signal.SIGKILL)
        self._thread.join(timeout=5)

    def _read(self) -> None:
        """Every line to the handler, then "ended", whatever the box sends: a handler error is
        logged, not fatal, and the end is always reported (or the box would never reconnect)."""
        probe: list[str] | None = None
        size = 0
        try:
            for line in _bounded_lines(self._proc.stdout):
                if probe is not None:
                    if line == "RMPROBE_END":
                        self._emit("probe", "\n".join(probe))
                        probe = None
                    elif (
                        len(probe) < PROBE_MAX_LINES
                        and size + len(line) < PROBE_MAX_CHARS
                    ):
                        probe.append(line)
                        size += len(line)
                    continue
                probe, size = self._line(line), 0
        finally:
            self._proc.wait()
            self._emit("ended", str(self._proc.returncode))

    def _emit(self, kind: str, value: str | None) -> None:
        try:
            self._handler(self.box_id, kind, value)
        except Exception:  # noqa: BLE001  one bad line or a full disk must not end the session
            LOG.exception(
                "heartbeat of %s: could not handle a %s line", self.box_id, kind
            )

    def _line(self, line: str) -> list[str] | None:
        """Hand one line to the handler; a list when a plant check's answers start."""
        fields = line.split("\t")
        tag = fields[0].strip()
        if tag == "RMHB" and len(fields) >= 3:
            self._emit("beat", "\t".join(fields[2:])[:MESSAGE_LEN])
        elif tag == "RMPROBE":
            return []
        elif tag == "RMSAME":
            self._emit("probe", None)
        elif tag == "RMNOTE":
            self._emit("note", " ".join(fields[1:])[:MESSAGE_LEN])
        elif (
            line.startswith("Starting session with SessionId:")
            and self._session_id_expected
        ):
            # only the AWS client's own first line, and only an id's characters: what a box
            # prints must never choose which session the map ends with the operator's credentials
            self._session_id_expected = False
            session_id = line.split(":", 1)[1].strip()
            if SESSION_ID.fullmatch(session_id):
                self._emit("session", session_id)
        elif line.strip() and not line.startswith("Exiting session"):
            self._emit("message", _printable(line.strip())[:MESSAGE_LEN])
        if tag.startswith("RM"):
            self._session_id_expected = False
        return None


def _bounded_lines(stream) -> Iterator[str]:
    """The stream's lines without their line ending, each cut to MAX_LINE characters (the rest
    of an over-long line is dropped): a box cannot make the map hold an unbounded line."""
    if stream is None:
        return
    while True:
        line = stream.readline(MAX_LINE + 1)
        if not line:
            return
        if len(line) > MAX_LINE and not line.endswith("\n"):
            while True:  # drop the rest of this line
                rest = stream.readline(MAX_LINE)
                if not rest or rest.endswith("\n"):
                    break
        yield line[:MAX_LINE].rstrip("\r\n")


def _holding(state: dict, now: float) -> bool:
    """The box's open session holds its checks back: it has said the box is busy, or it opened
    less than DEFER_GRACE ago with a hold from an earlier session."""
    if not (state.get("open") and state.get("deferred")):
        return False
    return (
        bool(state.get("deferral_heard"))
        or now - state.get("opened_at", now) < DEFER_GRACE
    )


def _resumed(state: dict) -> dict:
    """A box's state once its plant checks are no longer held back (the busy note goes with them;
    any other note stays)."""
    note = None if state.get("note") == BUSY_NOTE else state.get("note")
    return {**state, "deferred": False, "deferral_heard": False, "note": note}


def _printable(text: str) -> str:
    return "".join(ch if ch.isprintable() else " " for ch in text)


def _signal_group(pid: int, sig: int) -> None:
    try:
        os.killpg(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def terminate_ssm_session(region: str | None, session_id: str) -> None:
    """Ask SSM to end a session (and the loop on the box); never raises. A failure is logged:
    until SSM ends it, the loop on a Windows box runs on (at most RM_MAX, 55 min)."""
    argv = ["aws", *(["--region", region] if region else []), "ssm", "terminate-session",
            "--session-id", session_id]  # fmt: skip
    try:
        done = subprocess.run(
            argv, capture_output=True, text=True, timeout=20, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        LOG.warning("could not end SSM session %s: %s", session_id, type(exc).__name__)
        return
    if done.returncode != 0:
        reason = (done.stderr.strip().splitlines() or ["no error output"])[0][:200]
        LOG.warning("could not end SSM session %s: %s", session_id, reason)


# ── every box's session ───────────────────────────────────────────────────────────────────────
class Watcher:
    """Holds one heartbeat session open per box and remembers what each box last said."""

    def __init__(self, region: str | None = None, clock: Callable[[], float] = time.time,
                 launch: Callable[[str, list[str], Handler], Session] = Session,
                 terminate: Callable[[str | None, str], None] = terminate_ssm_session) -> None:  # fmt: skip
        self.region, self.clock, self._launch, self._terminate = (
            region,
            clock,
            launch,
            terminate,
        )
        self.on_probe: Callable[[str, str | None, float], None] | None = None
        self._lock = threading.Lock()
        self._sessions: dict[str, Session] = {}
        self._state: dict[str, dict] = {}
        self._opened = 0  # sessions opened so far: each one's number tags its lines
        self._closed = False
        self._ending: list[threading.Thread] = []  # terminate-session calls under way
        self._ended_ids: set[str] = set()

    def sync(self, wanted: dict[str, list[str]]) -> None:
        """Hold a session open to every box in `wanted` (box id -> the command that starts its
        heartbeat) and close the rest. A session that ended is opened again: at once after a
        normal end, after a growing pause when it never reported in. One that is open but has
        said nothing for STALL_AFTER seconds is stopped, and so ends and is opened again."""
        if self._closed:
            return
        now = self.clock()
        self._drop_stale_holds(now)
        for box_id in [b for b, s in self._sessions.items() if wanted.get(b) != s.argv]:
            self._close(box_id)
        for box_id, argv in wanted.items():
            session = self._sessions.get(box_id)
            state = self.state(box_id) or {}
            if session is not None and session.alive():
                if state.get("open") and now - state.get("heard_at", now) > STALL_AFTER:
                    session.stop()  # its end is recorded like any other: retried, ended on AWS
                continue
            if state.get("open") or now < state.get("retry_at", 0.0):
                continue  # its end not yet recorded, or pausing before a retry
            self._open(box_id, argv, now)

    def state(self, box_id: str) -> dict | None:
        """What this box's heartbeat last said (None: the map does not watch it)."""
        with self._lock:
            state = self._state.get(box_id)
            return dict(state) if state is not None else None

    def probing(self, box_id: str, now: float) -> bool:
        """True while this box's session checks its plants, so Run Command need not: its last
        answers (or its resuming, when the next answers are on their way) are fresh, or it holds
        its checks back while the box is busy."""
        state = self.state(box_id) or {}
        return (
            self.deferring(box_id, now)
            or now - (state.get("probe_at") or 0.0) < PROBE_FRESH
        )

    def deferring(self, box_id: str, now: float) -> bool:
        """True while this box's open session holds its plant checks back because the box is busy
        (it still runs one every BUSY_MAX): a probe of the map's own would only add to the load.
        A hold left by an earlier session counts for the new one's first DEFER_GRACE seconds."""
        return _holding(self.state(box_id) or {}, now)

    def _drop_stale_holds(self, now: float) -> None:
        """A hold left by an earlier session goes once the open one has had DEFER_GRACE seconds to
        say the box is still busy and has not: the page stops waiting, and the map may probe."""
        with self._lock:
            self._state = {
                box_id: _resumed(state)
                if state.get("open")
                and state.get("deferred")
                and not _holding(state, now)
                else state
                for box_id, state in self._state.items()
            }

    def close(self) -> None:
        """End every session and wait for SSM to end its side (the map is stopping)."""
        self._closed = True
        for box_id in list(self._sessions):
            self._close(box_id, forget=True)
        with self._lock:
            ending = list(self._ending)
        for thread in ending:
            thread.join(timeout=25)

    def _end_on_aws(self, session_id: str | None) -> None:
        """Ask SSM to end a session, once, without holding up the caller: the loop on the box
        keeps running until SSM ends its side."""
        with self._lock:
            if not session_id or session_id in self._ended_ids:
                return
            self._ended_ids = {*self._ended_ids, session_id}
        thread = threading.Thread(target=self._terminate, args=(self.region, session_id),
                                  name="watch-end", daemon=True)  # fmt: skip
        with (
            self._lock
        ):  # reader threads and the loop both add calls; close() waits for all of them
            self._ending = [t for t in self._ending if t.is_alive()] + [thread]
        thread.start()

    def _open(self, box_id: str, argv: list[str], now: float) -> None:
        key = hash(
            tuple(argv)
        )  # the command names the instance: a new one starts afresh
        with self._lock:
            old = self._state.get(box_id, {})
            old = old if old.get("key") == key else {}
            self._opened += 1
            gen = self._opened
            # a box's checks held back stay so across sessions until a session says otherwise (by
            # resuming, or by answering without saying the box is busy): no timeline flicker
            self._state = {**self._state, box_id: {**old, "open": True, "opened_at": now, "gen": gen, "key": key,
                                                   "heard_at": now, "session_id": None, "beats": 0,
                                                   "deferral_heard": False}}  # fmt: skip

        def handler(box: str, kind: str, value: str | None) -> None:
            self._handle(box, kind, value, gen)

        try:
            self._sessions = {
                **self._sessions,
                box_id: self._launch(box_id, argv, handler),
            }
        except OSError as exc:
            handler(box_id, "message", f"cannot start {argv[0]}: {type(exc).__name__}")
            handler(box_id, "ended", "-1")

    def _close(self, box_id: str, forget: bool = False) -> None:
        """End the box's session. What it last said is kept (a box rebooting during its setup
        must not read as down) unless `forget`; a new instance starts afresh anyway (_open)."""
        session = self._sessions.get(box_id)
        self._sessions = {k: v for k, v in self._sessions.items() if k != box_id}
        if session is not None:
            session.stop()
        self._end_on_aws((self.state(box_id) or {}).get("session_id"))
        with self._lock:
            state = self._state.get(box_id)
            if forget or state is None:
                self._state = {k: v for k, v in self._state.items() if k != box_id}
            else:
                self._state = {**self._state, box_id: {**state, "open": False}}

    def _handle(self, box_id: str, kind: str, value: str | None, gen: int) -> None:
        """One line from session number `gen` of this box (runs on its reader thread); lines from
        a session the map has since replaced are dropped."""
        now = self.clock()
        with self._lock:
            state = dict(self._state.get(box_id, {}))
            if state.get("gen") != gen:
                return
            if kind == "beat":
                status, _, detail = (value or "").partition("\t")
                # when this setup run began (a re-run, or the map started during it: from then)
                since = (
                    state.get("setup_since") if state.get("status") == "setup" else None
                ) or now
                state = {**state, "beat_at": now, "heard_at": now, "status": status, "detail": detail or None,
                         "setup_since": since if status == "setup" else None,
                         "beats": state.get("beats", 0) + 1, "failures": 0, "message": None}  # fmt: skip
            elif kind == "probe":
                state = {**state, "probe_at": now, "heard_at": now}
                if state.get("deferred") and not state.get("deferral_heard"):
                    state = _resumed(
                        state
                    )  # a new session answered without saying it is busy
            elif (
                kind == "note" and value == BUSY_NOTE
            ):  # its checks wait for the busy box
                state = {
                    **state,
                    "note": value,
                    "deferred": True,
                    "deferral_heard": True,
                }
            elif kind == "note" and value == RESUMED_NOTE:
                # checking again: its next answers are on their way, so it still stands in
                state = {**_resumed(state), "probe_at": now}
            elif kind in ("note", "message", "session"):
                state = {**state, {"session": "session_id"}.get(kind, kind): value}
            elif kind == "ended":
                failures = state.get("failures", 0) + (0 if state.get("beats") else 1)
                pause = (
                    0.0
                    if not failures
                    else RECONNECT_AFTER[min(failures, len(RECONNECT_AFTER)) - 1]
                )
                state = {
                    **state,
                    "open": False,
                    "failures": failures,
                    "retry_at": now + pause,
                }
            self._state = {**self._state, box_id: state}
        if (
            kind == "ended"
        ):  # a session that ended by itself (a dropped link): end SSM's side too
            self._end_on_aws(state.get("session_id"))
        if kind == "probe" and self.on_probe is not None:
            self.on_probe(box_id, value, now)
