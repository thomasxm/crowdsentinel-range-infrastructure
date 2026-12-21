"""scripts/mcp_log_view.py: the CrowdSentinel MCP server's output as a person wants to watch it, one
line per tool call and one per result, coloured; the HTTP access lines and duplicate log lines gone.
The sample lines are the server's own (range-mcp.sh terminal and log file, 2026-12-05)."""

from __future__ import annotations

import importlib.util
import io
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "mcp_log_view", Path(__file__).resolve().parents[2] / "scripts" / "mcp_log_view.py"
)
view = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(view)

CALL = "22:08:33 | INFO     | >>> tool=list_detection_rules caller=- args={'limit': 50, 'search_term': 'powershell'}"
FILE_CALL = (
    "2026-12-05 21:11:23 | INFO     | crowdsentinel.toolcalls | >>> tool=execute_multiple_rules caller=- "
    "args={'rule_ids': ['" + "x" * 400 + "']}"
)
OK = "22:08:33 | INFO     | <<< tool=list_detection_rules status=ok elapsed_ms=6 result_bytes=606"
ERROR = "22:08:34 | INFO     | <<< tool=esql_query status=error elapsed_ms=225 error=BadRequestError(400)"
NOISE = [
    'INFO:     127.0.0.1:41194 - "POST /mcp/ HTTP/1.1" 200 OK',
    'INFO:     127.0.0.1:55670 - "GET /mcp/ HTTP/1.1" 200 OK',
    "22:08:33 | INFO     | MCP exchange: http=POST path=/mcp/ method=tools/call tool=esql_query bytes=328 status=200",
    "22:08:33 | INFO     | >>> CALL: list_detection_rules | limit=50",
    "22:08:33 | INFO     | <<< DONE: list_detection_rules | 0.01s",
]


def test_a_call_and_its_result_are_one_line_each_with_the_time():
    assert view.render(CALL, colour=False) == (
        "22:08:33 >>> list_detection_rules {'limit': 50, 'search_term': 'powershell'}"
    )
    assert view.render(OK, colour=False) == "22:08:33 <<< list_detection_rules ok 6 ms"
    assert view.render(ERROR, colour=False).startswith(
        "22:08:34 <<< esql_query ERROR 225 ms"
    )


def test_long_arguments_are_cut_to_one_screen_line():
    line = view.render(FILE_CALL, colour=False, width=120)
    assert (
        line.startswith("21:11:23 >>> execute_multiple_rules {'rule_ids'")
        and len(line) <= 120
    )


def test_access_lines_and_duplicates_are_dropped_other_lines_kept():
    for noise in NOISE:
        assert view.render(noise, colour=False) is None, noise
    start_up = "21:09:46 | INFO     | Loaded 6034 detection rules"
    assert view.render(start_up, colour=False) == start_up
    assert view.render(start_up, colour=False, only_calls=True) is None


def test_colour_marks_calls_results_and_errors_and_input_colour_is_ignored():
    coloured_in = (
        "\x1b[2m22:08:33\x1b[0m | \x1b[96mINFO\x1b[0m | >>> tool=demo caller=- args={}"
    )
    out = view.render(coloured_in, colour=True)
    assert view.CYAN in out and "demo" in out
    assert view.GREEN in view.render(OK, colour=True)
    assert view.RED in view.render(ERROR, colour=True)


def test_main_streams_stdin_to_stdout_line_by_line(monkeypatch):
    monkeypatch.setattr(
        "sys.stdin", io.StringIO("\n".join([NOISE[0], CALL, OK]) + "\n")
    )
    out = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)
    assert view.main(["--no-colour"]) == 0
    assert out.getvalue().splitlines() == [
        "22:08:33 >>> list_detection_rules {'limit': 50, 'search_term': 'powershell'}",
        "22:08:33 <<< list_detection_rules ok 6 ms",
    ]
