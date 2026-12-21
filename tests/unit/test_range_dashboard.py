"""Range map dashboard server: routes, the host and header checks, static files and the loop."""

import http.client
import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "range_dashboard", REPO / "scripts" / "range_dashboard.py"
)
rd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rd)


class FakeMap:
    def __init__(self):
        self.asked, self.refreshed, self.probed, self.postured = [], 0, [], []

    def snapshot(self):
        return {"boxes": [{"id": "local-ubuntu2404"}], "totals": {}, "events": []}

    def request_probe(self, box_id):
        self.asked.append(box_id)
        return box_id == "local-ubuntu2404"

    def refresh_health(self):
        self.refreshed += 1

    def due_probes(self):
        return ["local-ubuntu2404"] if self.refreshed == 1 else []

    def probe_box(self, box_id):
        self.probed.append(box_id)
        raise RuntimeError("probe blew up")  # the loop must survive it

    def due_posture(self):
        return ["local-ubuntu2404"] if self.refreshed == 1 else []

    def refresh_posture(self, box_id):
        self.postured.append(box_id)


@pytest.fixture
def server():
    fake = FakeMap()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    port = httpd.server_address[1]
    httpd.RequestHandlerClass = rd.make_handler(fake, port)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield fake, port
    httpd.shutdown()
    httpd.server_close()


def _ask(port, method, path, host=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(
        method, path, headers={"Host": host or f"127.0.0.1:{port}", **(headers or {})}
    )
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, dict(resp.getheaders()), body


def test_state_is_json_with_security_headers(server):
    _, port = server
    status, headers, body = _ask(port, "GET", "/api/state")
    assert status == 200 and json.loads(body)["boxes"][0]["id"] == "local-ubuntu2404"
    assert (
        headers["Content-Type"] == "application/json"
        and headers["X-Content-Type-Options"] == "nosniff"
    )
    assert (
        "default-src 'self'" in headers["Content-Security-Policy"]
        and headers["Cache-Control"] == "no-store"
    )


def test_the_page_and_its_files_are_served_and_nothing_else(server):
    _, port = server
    for path, ctype in (
        ("/", "text/html"),
        ("/rangemap.css", "text/css"),
        ("/rangemap.js", "text/javascript"),
        ("/rangemap_icons.js", "text/javascript"),
    ):
        status, headers, _ = _ask(port, "GET", path)
        assert status == 200 and headers["Content-Type"].startswith(ctype), path
    for path in (
        "/index.html",
        "/../pyproject.toml",
        "/rangemap_static/index.html",
        "/api/nope",
    ):
        assert _ask(port, "GET", path)[0] == 404, path


def test_another_host_name_is_refused(server):
    _, port = server
    assert _ask(port, "GET", "/api/state", host=f"evil.example:{port}")[0] == 403
    assert _ask(port, "GET", "/api/state", host=f"localhost:{port}")[0] == 200


def test_recheck_needs_the_header_and_a_known_box(server):
    fake, port = server
    assert (
        _ask(port, "POST", "/api/recheck/local-ubuntu2404")[0] == 403
    )  # a cross-site form cannot set it
    assert (
        _ask(
            port, "POST", "/api/recheck/local-ubuntu2404", headers={"X-Range-Map": "1"}
        )[0]
        == 202
    )
    assert (
        _ask(port, "POST", "/api/recheck/nope", headers={"X-Range-Map": "1"})[0] == 404
    )
    assert (
        _ask(port, "POST", "/api/recheck/../x", headers={"X-Range-Map": "1"})[0] == 404
    )
    assert fake.asked == ["local-ubuntu2404", "nope"]


def test_run_loop_keeps_going_when_a_probe_fails():
    fake = FakeMap()
    stop = threading.Event()
    with rd.ThreadPoolExecutor(max_workers=1) as pool:
        loop = threading.Thread(target=rd.run_loop, args=(fake, stop, pool))
        rd.LOOP_INTERVAL = 0.05
        loop.start()
        threading.Event().wait(0.4)
        stop.set()
        loop.join(timeout=5)
    assert (
        fake.probed == ["local-ubuntu2404"]
        and fake.postured == ["local-ubuntu2404"]
        and fake.refreshed > 2
    )


def test_parse_args_defaults_and_port_bounds(monkeypatch):
    monkeypatch.delenv("RANGEMAP_PORT", raising=False)
    args = rd.parse_args([])
    assert args.port == 8765 and not args.no_aws and args.runs_dir.name == "rangemap"
    assert rd.parse_args(["--no-aws", "--port", "9000"]).no_aws
    assert rd.parse_args(["--no-posture"]).no_posture and not args.no_posture
    assert rd.parse_args(["--no-watch"]).no_watch and not args.no_watch
    with pytest.raises(SystemExit):
        rd.parse_args(["--port", "80"])


def test_every_os_in_the_manifest_has_an_icon_and_its_licence():
    # the map draws each box with its OS logo; a box whose OS has none would show a blank tile
    from range_tools import rangemap as rm

    icons = (rd.STATIC_DIR / "rangemap_icons.js").read_text()
    for os_name in {b["os"] for b in rm.load_inventory()["boxes"]} | {"operator"}:
        assert f"  {os_name}: {{" in icons, os_name
    assert "CC BY 4.0" in icons and "fontawesome.com/license/free" in icons
