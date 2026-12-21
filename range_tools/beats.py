"""Render Beats configuration files from Jinja2 templates.

Critical (plan review C1/C2): the rendered Winlogbeat config MUST enable the
`powershell`, `sysmon`, and `security` modules — raw channel forwarding does not
populate the ECS fields CrowdSentinel's detection rules query.
"""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

_PROVISIONING = Path(__file__).resolve().parent.parent / "provisioning"


def _env(template_dir: Path) -> Environment:
    return Environment(
        loader=FileSystemLoader(str(template_dir)),
        undefined=StrictUndefined,
        keep_trailing_newline=True,
        autoescape=False,
    )


def _render(
    beat: str,
    subdir: str,
    es_host: str,
    es_username: str,
    ca_cert_path: str,
    template_dir: Path | None,
    es_password: str = "",
) -> str:
    tdir = template_dir or (_PROVISIONING / subdir)
    template = _env(tdir).get_template(f"{beat}.yml.j2")
    return template.render(
        es_host=es_host,
        es_username=es_username,
        ca_cert_path=ca_cert_path,
        es_password=es_password,
    )


def render_winlogbeat(
    es_host: str,
    es_username: str,
    ca_cert_path: str,
    es_password: str = "",
    template_dir: Path | None = None,
) -> str:
    """Render the Windows Winlogbeat config (modules enabled, TLS to ES).

    The Winlogbeat template renders the ES password in directly ({{ es_password }});
    on the range box bootstrap.ps1 supplies the ephemeral per-spin-up password.
    """
    return _render(
        "winlogbeat",
        "windows",
        es_host,
        es_username,
        ca_cert_path,
        template_dir,
        es_password=es_password,
    )


def render_auditbeat(
    es_host: str, es_username: str, ca_cert_path: str, template_dir: Path | None = None
) -> str:
    """Render the Linux Auditbeat config (primary ECS source — auditd + FIM)."""
    return _render(
        "auditbeat", "linux", es_host, es_username, ca_cert_path, template_dir
    )


def render_filebeat(
    es_host: str, es_username: str, ca_cert_path: str, template_dir: Path | None = None
) -> str:
    """Render the Linux Filebeat config (system module — syslog + auth)."""
    return _render(
        "filebeat", "linux", es_host, es_username, ca_cert_path, template_dir
    )
