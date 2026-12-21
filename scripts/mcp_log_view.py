#!/usr/bin/env python3
"""Show the CrowdSentinel MCP server's output as a person wants to watch it.

    ./switch-transport.sh http 2>&1 | python3 -u scripts/mcp_log_view.py          # range-mcp.sh
    tail -F <server log> | python3 -u scripts/mcp_log_view.py --only-calls        # range-mcp.sh watch

One line per tool call (">>> name args", cyan) and one per result ("<<< name ok|ERROR ms", green or
red), the time first. The HTTP access lines ("POST /mcp/ 200 OK"), the per-exchange lines and the
second copy of each call the server logs are dropped; start-up messages, warnings and errors pass
through as they are (unless --only-calls). Colour only on a terminal and without NO_COLOR.

Writes wait for a full terminal instead of failing: a terminal an earlier program left non-blocking
made the old watch die after its first line (2026-12-05).
"""

from __future__ import annotations

import os
import re
import shutil
import sys

RESET, DIM, BOLD = "\x1b[0m", "\x1b[2m", "\x1b[1m"
CYAN, GREEN, RED = "\x1b[36m", "\x1b[32m", "\x1b[31m"

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_NOISE = re.compile(
    r'INFO:\s+\S+ - "(?:POST|GET|DELETE) /mcp/?\S* HTTP/1\.[01]" \d+'  # uvicorn access lines
    r"|MCP exchange: "  # one line per HTTP exchange
    r"|>>> CALL: |<<< DONE: "  # the server logs each call twice: keep the >>>/<<< tool= pair
)
_TIME = re.compile(r"\b(\d{2}:\d{2}:\d{2})\b")
_CALL = re.compile(r">>> tool=(\w+)(?: caller=\S+)?(?: args=(.*))?$")
_DONE = re.compile(r"<<< tool=(\w+) status=(\w+)(?:.*?\belapsed_ms=(\d+))?(.*)$")


def render(
    line: str, colour: bool, width: int = 160, only_calls: bool = False
) -> str | None:
    """The line to show for one line of server output, or None to drop it."""
    plain = _ANSI.sub("", line.rstrip("\n"))
    if _NOISE.search(plain):
        return None
    time = _TIME.search(plain)
    stamp = time.group(1) if time else ""
    call = _CALL.search(plain)
    if call:
        name, args = call.group(1), (call.group(2) or "").strip()
        text = f"{stamp} >>> {name} {args}".strip()
        if len(text) > width:
            text = text[: width - 3] + "..."
        if colour:
            text = text.replace(
                f">>> {name}", f"{CYAN}>>>{RESET} {BOLD}{name}{RESET}", 1
            )
            text = text.replace(stamp, f"{DIM}{stamp}{RESET}", 1) if stamp else text
        return text
    done = _DONE.search(plain)
    if done:
        name, status, ms, rest = done.groups()
        ok = status == "ok"
        verdict = "ok" if ok else "ERROR"
        tail = f" {ms} ms" if ms else ""
        detail = "" if ok else (" " + rest.strip())[: max(0, width - 40)]
        text = f"{stamp} <<< {name} {verdict}{tail}{detail}".strip()
        if colour:
            hue = GREEN if ok else RED
            text = text.replace(
                f"<<< {name} {verdict}",
                f"{hue}<<<{RESET} {BOLD}{name}{RESET} {hue}{verdict}{RESET}",
                1,
            )
            text = text.replace(stamp, f"{DIM}{stamp}{RESET}", 1) if stamp else text
        return text
    return None if only_calls else line.rstrip("\n")


def _write(text: str) -> None:
    """Write one line, waiting for a full terminal (never dropping it, never dying on EAGAIN)."""
    data = (text + "\n").encode("utf-8", "replace")
    try:
        fd = (
            sys.stdout.fileno()
        )  # a StringIO (tests) has none: it raises io.UnsupportedOperation
        os.set_blocking(fd, True)
    except (OSError, ValueError, AttributeError):
        sys.stdout.write(text + "\n")
        sys.stdout.flush()
        return
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    only_calls = "--only-calls" in args
    colour = (
        "--no-colour" not in args
        and not os.environ.get("NO_COLOR")
        and sys.stdout.isatty()
    )
    width = shutil.get_terminal_size((160, 24)).columns
    for line in sys.stdin:
        shown = render(line, colour=colour, width=width, only_calls=only_calls)
        if shown is not None:
            _write(shown)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (
        BrokenPipeError
    ):  # whatever read us (head, a closed pager) stopped reading: done
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
