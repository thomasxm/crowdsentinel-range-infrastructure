"""Unit tests for scripts/evtx_bulk_ingest.py option defaults (free, no AWS, no ES).

The defaults must work for anyone who clones the repo: nothing tied to one machine, user or
home network. The Elasticsearch URL comes from ELASTICSEARCH_HOSTS or the range's own tunnel
(localhost:RANGE_LPORT); the EVTX directory from --evtx-dir or EVTX_DIR, with no guessed path.
"""

import importlib.util
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
MOD = REPO / "scripts" / "evtx_bulk_ingest.py"


def _load():
    spec = importlib.util.spec_from_file_location("evtx_bulk_ingest", MOD)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _args(argv, environ):
    return _load().parse_args(argv, environ)


def test_es_host_defaults_to_the_range_tunnel():
    assert _args(["--evtx-dir", "d"], {}).es_host == "https://localhost:19200"


def test_es_host_follows_range_lport():
    assert (
        _args(["--evtx-dir", "d"], {"RANGE_LPORT": "29200"}).es_host
        == "https://localhost:29200"
    )


def test_es_host_from_elasticsearch_hosts_takes_the_first_entry():
    environ = {
        "ELASTICSEARCH_HOSTS": " https://es.example:9200 , https://b.example:9200",
        "RANGE_LPORT": "29200",
    }
    assert _args(["--evtx-dir", "d"], environ).es_host == "https://es.example:9200"


def test_es_host_flag_beats_the_environment():
    environ = {"ELASTICSEARCH_HOSTS": "https://es.example:9200"}
    assert (
        _args(["--evtx-dir", "d", "--es-host", "http://other:9200"], environ).es_host
        == "http://other:9200"
    )


def test_evtx_dir_from_the_environment():
    assert _args([], {"EVTX_DIR": "/data/evtx"}).evtx_dir == "/data/evtx"


def test_evtx_dir_flag_beats_the_environment():
    assert (
        _args(["--evtx-dir", "/flag/evtx"], {"EVTX_DIR": "/data/evtx"}).evtx_dir
        == "/flag/evtx"
    )


def test_evtx_dir_is_required_when_not_given(capsys):
    with pytest.raises(SystemExit) as exit_info:
        _args([], {})
    assert exit_info.value.code == 2
    assert "EVTX_DIR" in capsys.readouterr().err


def test_no_machine_specific_defaults_in_the_source():
    source = MOD.read_text(encoding="utf-8")
    personal = re.findall(
        r"/home/[a-z_]\w*|/Users/\w+|C:\\\\Users\\\\\w+|\b192\.168\.\d+\.\d+\b", source
    )
    assert personal == [], f"machine-specific values in {MOD.name}: {personal}"


@pytest.mark.parametrize(
    "environ",
    [
        {"ELASTICSEARCH_HOSTS": " , "},
        {"RANGE_LPORT": ""},
        {"ELASTICSEARCH_HOSTS": "", "RANGE_LPORT": ""},
    ],
)
def test_blank_environment_values_fall_back_to_the_range_tunnel(environ):
    assert _args(["--evtx-dir", "d"], environ).es_host == "https://localhost:19200"


def test_blank_evtx_dir_counts_as_not_given(capsys):
    with pytest.raises(SystemExit) as exit_info:
        _args([], {"EVTX_DIR": ""})
    assert exit_info.value.code == 2


@pytest.mark.parametrize(
    ("argv", "environ"),
    [
        ([], {"ELASTICSEARCH_HOSTS": "https://es.example:9200/"}),
        (["--es-host", "https://es.example:9200/"], {}),
    ],
)
def test_trailing_slash_is_dropped_from_the_es_url(argv, environ):
    assert (
        _args(["--evtx-dir", "d", *argv], environ).es_host == "https://es.example:9200"
    )


def test_credentials_and_tls_follow_the_environment():
    environ = {
        "ELASTICSEARCH_USERNAME": "elastic",
        "ELASTICSEARCH_PASSWORD": "pw",  # pragma: allowlist secret  (test fixture, not real)
        "VERIFY_CERTS": "false",
    }
    args = _args(["--evtx-dir", "d"], environ)
    assert (args.es_user, args.es_password, args.es_ca_verify) == (
        "elastic",
        "pw",
        "false",
    )


def test_without_environment_there_is_no_auth_and_tls_is_verified():
    args = _args(["--evtx-dir", "d"], {})
    assert (args.es_user, args.es_password, args.es_ca_verify) == ("", "", "true")


def test_missing_dir_message_points_at_the_public_samples(capsys):
    with pytest.raises(SystemExit):
        _args([], {})
    assert "github.com/sbousseaden/EVTX-ATTACK-SAMPLES" in capsys.readouterr().err


def test_default_es_host_reads_the_environment_only():
    m = _load()
    assert m.default_es_host({}) == "https://localhost:19200"
    assert m.default_es_host({"RANGE_LPORT": "29200"}) == "https://localhost:29200"
    assert (
        m.default_es_host({"ELASTICSEARCH_HOSTS": "https://a:9200,https://b:9200"})
        == "https://a:9200"
    )
