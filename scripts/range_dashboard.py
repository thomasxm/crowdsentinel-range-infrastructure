#!/usr/bin/env python3
"""Range map dashboard: a local, read-only page of the range's boxes and their planted weaknesses.

    make range-map                                   # http://127.0.0.1:8765
    uv run python scripts/range_dashboard.py [--port 8765] [--no-aws] [--no-posture] [--no-watch]
                                             [--region eu-west-2]

Boxes and plants come from provisioning/posture/plants.yaml. Each running box keeps a heartbeat
session open (range_tools/rangemap_watch.py: docker exec, or SSM Session Manager on AWS) that
reports in every 2 s with the box's setup state and plant answers; polling and the read-only probes
in range_tools/rangemap_collect.py cover the rest. It listens on 127.0.0.1 only, answers only requests addressed to
127.0.0.1 or localhost (no DNS rebinding), and its one write, "re-check this box now", needs a
custom header a cross-site form cannot send. Nothing it does changes a box.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import signal
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from range_tools import rangemap as rm  # noqa: E402
from range_tools.rangemap_state import RangeMap  # noqa: E402
from range_tools.rangemap_watch import Watcher  # noqa: E402

LOG = logging.getLogger("range-map")
STATIC_DIR = REPO / "range_tools" / "rangemap_static"
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/rangemap.css": ("rangemap.css", "text/css; charset=utf-8"),
          "/rangemap.js": ("rangemap.js", "text/javascript; charset=utf-8"),
          "/rangemap_icons.js": ("rangemap_icons.js", "text/javascript; charset=utf-8")}  # fmt: skip
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
RECHECK = re.compile(r"/api/recheck/([a-z0-9-]{1,40})")
LOOP_INTERVAL = 2.0


def make_handler(rmap: RangeMap, port: int) -> type[BaseHTTPRequestHandler]:
    """A request handler bound to this map, answering only requests for 127.0.0.1/localhost:port."""
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "range-map"
        sys_version = ""

        def log_message(self, fmt: str, *args) -> None:  # requests are not logged
            return

        def _send(self, status: int, body: bytes, ctype: str) -> None:
            self.send_response(status)
            for name, value in {
                **HEADERS,
                "Content-Type": ctype,
                "Content-Length": str(len(body)),
            }.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, data: dict) -> None:
            self._send(status, json.dumps(data).encode(), "application/json")

        def do_GET(self) -> None:  # noqa: N802 (the http.server name)
            path = self.path.split("?", 1)[0]
            if self.headers.get("Host", "") not in hosts:
                return self._json(
                    403, {"error": "this page answers on 127.0.0.1 or localhost only"}
                )
            if path == "/api/state":
                return self._json(200, rmap.snapshot())
            if path in STATIC:
                name, ctype = STATIC[path]
                return self._send(200, (STATIC_DIR / name).read_bytes(), ctype)
            return self._json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if (
                self.headers.get("Host", "") not in hosts
                or self.headers.get("X-Range-Map") != "1"
            ):
                return self._json(403, {"error": "forbidden"})
            match = RECHECK.fullmatch(path)
            if not match or not rmap.request_probe(match.group(1)):
                return self._json(404, {"error": "no such box"})
            return self._json(202, {"queued": match.group(1)})

    return Handler


def run_loop(rmap: RangeMap, stop: threading.Event, pool: ThreadPoolExecutor) -> None:
    """Refresh health every LOOP_INTERVAL and start each due probe and posture read (one of each
    at a time per box)."""
    running: set[tuple[str, str]] = set()
    guard = threading.Lock()

    def work(kind: str, box_id: str) -> None:
        try:
            (rmap.probe_box if kind == "probe" else rmap.refresh_posture)(box_id)
        except (
            Exception
        ):  # one box's failure must never stop the loop; the reason goes to the log
            LOG.exception("%s of %s failed", kind, box_id)
        finally:
            with guard:
                running.discard((kind, box_id))

    while not stop.is_set():
        try:
            rmap.refresh_health()
            due = [("probe", b) for b in rmap.due_probes()] + [
                ("posture", b) for b in rmap.due_posture()
            ]
            for task in due:
                with guard:
                    if task in running:
                        continue
                    running.add(task)
                pool.submit(work, *task)
        except Exception:  # the same: log and carry on
            LOG.exception("health refresh failed")
        stop.wait(LOOP_INTERVAL)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Command-line options (the port must be a non-privileged one)."""
    parser = argparse.ArgumentParser(
        description="Range map dashboard (local, read-only)"
    )
    parser.add_argument(
        "--port", type=int, default=int(os.environ.get("RANGEMAP_PORT", "8765"))
    )
    parser.add_argument(
        "--region",
        default=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"),
    )
    parser.add_argument(
        "--no-aws", action="store_true", help="only the local Docker box (no AWS calls)"
    )
    parser.add_argument(
        "--no-posture",
        action="store_true",
        help="do not read CrowdSentinel posture findings",
    )
    parser.add_argument(
        "--no-watch",
        action="store_true",
        help="no heartbeat sessions: health from polling only",
    )
    parser.add_argument("--runs-dir", type=Path, default=REPO / ".runs" / "rangemap")
    args = parser.parse_args(argv)
    if not 1024 <= args.port <= 65535:
        parser.error("--port must be between 1024 and 65535")
    return args


def main(argv: list[str] | None = None) -> int:
    """Start the collectors and serve the page until interrupted."""
    args = parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s range-map: %(message)s")
    watcher = None if args.no_watch else Watcher(region=args.region)
    rmap = RangeMap(rm.load_inventory(), args.runs_dir, region=args.region, aws=not args.no_aws,
                    posture=not args.no_posture, watcher=watcher)  # fmt: skip
    server = ThreadingHTTPServer(("127.0.0.1", args.port), BaseHTTPRequestHandler)
    server.RequestHandlerClass = make_handler(rmap, server.server_address[1])
    signal.signal(
        signal.SIGTERM, _interrupt
    )  # a kill ends the sessions on the boxes too
    stop = threading.Event()
    with ThreadPoolExecutor(max_workers=4, thread_name_prefix="probe") as pool:
        loop = threading.Thread(target=run_loop, args=(rmap, stop, pool), daemon=True)
        loop.start()
        LOG.info(
            "range map on http://127.0.0.1:%d (AWS %s, heartbeat sessions %s)",
            server.server_address[1],
            "off" if args.no_aws else "on",
            "off" if watcher is None else "on",
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            for sig in (
                signal.SIGINT,
                signal.SIGTERM,
            ):  # a second Ctrl-C must not cut the cleanup short
                signal.signal(sig, signal.SIG_IGN)
            rmap.stop()  # before the sessions end, or every box would be recorded as late
            stop.set()
            server.server_close()
            loop.join(timeout=30)
            if watcher is not None:
                LOG.info("ending the heartbeat sessions")
                watcher.close()
    return 0


def _interrupt(_signum: int, _frame: object) -> None:
    raise KeyboardInterrupt


if __name__ == "__main__":
    sys.exit(main())
