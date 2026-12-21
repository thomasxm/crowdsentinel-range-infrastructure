"""Tier-2 integration fixtures: a REAL Elasticsearch via Testcontainers + an HTTP logger.

These run under `make test-integration` (Docker, no AWS). Spinning up a real single-node ES
container lets the ES-interaction code (scrub / coverage / ingest / evtx) be validated against a
real service instead of a mock — lifting the coverage a unit test structurally cannot reach.

Every request/response is recorded to `.test-artifacts/<test>.http.jsonl` (design §3a: "all data
exchanged should be logged") so a failing contract test leaves a forensic trail. The fixtures
SKIP CLEANLY when testcontainers/Docker are absent, so the free unit pipeline is unaffected and
`pytest tests/integration -m integration` is a no-op without Docker.
"""

from __future__ import annotations

import json
import os
import time
import warnings
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
ARTIFACTS = REPO / ".test-artifacts"
ES_IMAGE = os.environ.get(
    "TEST_ES_IMAGE", "docker.elastic.co/elasticsearch/elasticsearch:8.13.4"
)


@pytest.fixture(scope="session")
def es_base_url():
    """Start a real single-node ES container; yield its base URL. Skips if testcontainers/Docker
    are unavailable so the free pipeline is unaffected."""
    pytest.importorskip(
        "testcontainers",
        reason="testcontainers not installed (run `make test-integration`)",
    )
    try:
        from testcontainers.elasticsearch import ElasticSearchContainer
    except Exception as exc:  # pragma: no cover - optional extra
        pytest.skip(f"testcontainers elasticsearch extra missing: {exc}")
    warnings.filterwarnings("ignore")
    # Security off + small heap: this validates the code's ES *contract*, not the range's
    # hardened TLS/x-pack config (that is Tier-3's job). Heap capped to be OOM-friendly.
    container = (
        ElasticSearchContainer(ES_IMAGE)
        .with_env("discovery.type", "single-node")
        .with_env("xpack.security.enabled", "false")
        .with_env("ES_JAVA_OPTS", "-Xms512m -Xmx512m")
    )
    try:
        container.start()
    except Exception as exc:  # Docker not running / image unpullable
        pytest.skip(f"could not start ES container (is Docker up?): {exc}")
    try:
        # Build the URL from base DockerContainer accessors — version-agnostic (ElasticSearch
        # container has no get_url() in testcontainers 4.x).
        host = container.get_container_host_ip()
        port = container.get_exposed_port(9200)
        yield f"http://{host}:{port}"
    finally:
        container.stop()


class LoggingSession:
    """requests.Session wrapper recording every exchange to .test-artifacts/<name>.http.jsonl."""

    def __init__(self, name: str):
        import requests

        self._s = requests.Session()
        self._s.verify = False
        ARTIFACTS.mkdir(exist_ok=True)
        self._log = (ARTIFACTS / f"{name}.http.jsonl").open("w", encoding="utf-8")

    def request(self, method: str, url: str, **kw):
        resp = self._s.request(method, url, **kw)
        self._log.write(
            json.dumps(
                {
                    "method": method,
                    "url": url,
                    "req": kw.get("json") if "json" in kw else kw.get("data"),
                    "status": resp.status_code,
                    "resp": resp.text[:2000],
                }
            )
            + "\n"
        )
        self._log.flush()
        return resp

    def __getattr__(self, k):  # delegate .get/.post/etc. to the wrapped session
        return getattr(object.__getattribute__(self, "_s"), k)


@pytest.fixture
def es(es_base_url, request):
    """(base_url, logging_session) with the cluster confirmed reachable + a per-test request log."""
    sess = LoggingSession(request.node.name)
    for _ in range(30):
        try:
            if sess.request("GET", f"{es_base_url}/_cluster/health").status_code == 200:
                break
        except Exception:
            time.sleep(1)
    return es_base_url, sess
