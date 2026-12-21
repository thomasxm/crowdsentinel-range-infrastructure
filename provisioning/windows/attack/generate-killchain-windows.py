#!/usr/bin/env python3
"""Render the curated Windows ATT&CK kill-chain to a self-contained PowerShell file
at BUILD time -- the Windows counterpart of provisioning/linux/attack/generate-killchain.py.

Why: running atomics through ART's Invoke-AtomicTest installs the framework at
``C:\\AtomicRedTeam`` and resolves payloads under ``...\\ExternalPayloads``, so the
genuine technique's OWN command line / Sysmon message names "AtomicRedTeam" -- a giant
"this is a lab rig" tell (and it made the scrub delete real technique evidence, e.g.
T1560 Compress-Archive). Since we pin and verify every test, we extract the raw command
here and run it DIRECTLY on the box (powershell.exe / cmd.exe children) -- no ART install,
no Invoke-AtomicTest, no C:\\AtomicRedTeam. Output: windows-killchain.generated.ps1
(committed, auditable).

Run locally (NOT on the range, NEVER executes atomics -- render only):
    python3 generate-killchain-windows.py > windows-killchain.generated.ps1
"""

import argparse
import base64
import os
import re
import sys
import urllib.request
from pathlib import Path

import yaml

SHA = "3280d9bd321959adf8156e0e49086e8da097a21b"  # pragma: allowlist secret  (git commit, not a secret)
BASE = f"https://raw.githubusercontent.com/redcanaryco/atomic-red-team/{SHA}/atomics"

# Benign staging dir substituted for ART's $PathToAtomicsFolder / C:\AtomicRedTeam, so a
# technique that reads/writes a payload path no longer names the rig. Created by the runner.
STAGE_DIR = r"C:\ProgramData\Microsoft\Windows\Caches"

# Curated chain, kept in lock-step with attack-tools.ps1's coverage intent.
# (stage, technique, test_number_at_PINNED_SHA, overrides, cleanup?)
# test numbers are chosen for the PINNED SHA and prefer BUILT-IN tooling (no rar.exe etc.)
# + non-destructive behaviour. Re-verify telemetry on the box after any SHA bump.
CHAIN = [
    # ── Recon: read-only CLI / WMI discovery → Sysmon EID 1 + Security 4688 ──
    ("Recon", "T1082", 1, {}, False),  # systeminfo (comm)
    ("Recon", "T1016", 1, {}, False),  # ipconfig /all (comm)
    ("Recon", "T1049", 1, {}, False),  # netstat (comm)
    ("Recon", "T1033", 1, {}, False),  # whoami (comm)
    ("Recon", "T1057", 2, {}, False),  # tasklist (comm)
    ("Recon", "T1012", 1, {}, False),  # reg query Run keys (comm)
    ("Recon", "T1087.001", 8, {}, False),  # enumerate local accounts (comm)
    ("Recon", "T1069.001", 2, {}, False),  # local permission groups (comm)
    ("Recon", "T1518.001", 1, {}, False),  # security software discovery (comm)
    # ── Delivery / Execution: LOLBins + scripting engines ──
    ("Delivery", "T1059.003", 2, {}, False),  # cmd.exe write+display (comm)
    ("Delivery", "T1059.007", 1, {}, False),  # cscript JScript (comm)
    ("Delivery", "T1197", 1, {}, False),  # bitsadmin download (comm)
    # ── Installation / Persistence ──
    # T1547.001 Run key is left IN PLACE (no cleanup) so an investigation can actually find a
    # surviving persistence artefact (HKCU\...\Run value). T1053.005 still self-cleans so the box
    # isn't littered with two persistences.
    (
        "Install",
        "T1547.001",
        1,
        {},
        False,
    ),  # HKCU Run key (comm) — PERSISTS (no cleanup)
    ("Install", "T1053.005", 2, {}, True),  # schtasks /create local (comm, Cleanup)
    # ── Command and Control ──
    # Self-contained Resolve-DnsName loop (no bundled script); benign overrides keep the
    # subdomain/domain free of ART tells. → Sysmon EID 22 (DNS) telemetry.
    (
        "C2",
        "T1071.004",
        1,
        {
            "query_volume": 25,
            "query_type": "A",
            "subdomain": "telemetry",
            "domain": "example.com",
        },
        False,
    ),
    # ── Actions on Objectives / Collection ──
    ("Actions", "T1005", 1, {}, False),  # local data search (powe)
    ("Actions", "T1552.001", 4, {}, False),  # findstr password search (powe)
    (
        "Actions",
        "T1560.001",
        11,
        {},
        False,
    ),  # Makecab archive (comm, built-in; no rar.exe)
    # ── Exfiltration: HTTP POST of a local file to an EXTERNAL host -> real egress connection
    # (Sysmon EID 3) so an IR can see exfil, not just collection. Override the loopback default
    # to example.com (external, non-RFC1918) and a small text file. Non-destructive (read+POST).
    (
        "Exfiltration",
        "T1048.003",
        4,
        {"ip_address": "http://www.example.com", "input_file": "C:\\Windows\\win.ini"},
        False,
    ),
]

# Hard denylist: if any rendered command matches, ABORT -- defence-in-depth so a destructive
# Windows atomic can never slip into the generated file.
DENY = [
    r"\bformat\s+[a-z]:",
    r"\b(del|erase)\b.*/[sf].*[a-z]:\\",
    r"\brd\b.*/s.*[a-z]:\\",
    r"\bcipher\s+/w",
    r"\bvssadmin\b.*\bdelete\b",
    r"\bwbadmin\b.*\bdelete\b",
    r"\bbcdedit\b",
    r"\bdiskpart\b",
    r"\bfsutil\b.*\bdeletejournal\b",
    r"\b(shutdown|stop-computer|restart-computer|restart-pc)\b",
    r"\breg(\.exe)?\s+delete\b.*\\(SYSTEM|SECURITY|SAM)\b",
    r"remove-item.*[a-z]:\\\s.*-recurse",
    r"-recurse\s+-force.*[a-z]:\\?\s*$",
    r"mkfs|--no-preserve-root",
]

# Behaviour-preserving cosmetic renames (literal, run FIRST). Path tells → benign staging
# dir. Applied to run AND cleanup so create/delete stay paired; the technique is unchanged
# (same reg key / task / file -- only the name/path differs).
REWRITE = [
    (r"$PathToAtomicsFolder", STAGE_DIR),
    ("PathToAtomicsFolder", STAGE_DIR),
    (r"C:\AtomicRedTeam\atomics", STAGE_DIR),
    (r"C:\AtomicRedTeam", STAGE_DIR),
    ("ExternalPayloads", "Caches"),
]

# Regex renames (after literals). Case/spacing-insensitive so they catch the framework name
# however it is spelled (folder "AtomicRedTeam", URL slug "atomic-red-team", reg value
# "Atomic Red Team", lowercase payload "atomicredteam"). URL rules stop at a quote/space so
# they never eat the closing delimiter of the surrounding command.
REGEX_REWRITE = [
    (re.compile(r"(?i)atomic[\s-]?red[\s-]?team"), "WindowsCache"),
    (re.compile(r"(?i)invoke-atomic\w*"), "Invoke-SysTask"),
    (re.compile(r"(?i)redcanaryco"), "microsoft"),
    # Any raw.githubusercontent / github URL -> neutral host (no github tell in telemetry).
    (
        re.compile(r"https://raw\.githubusercontent\.com/[^\s\"']*"),
        "https://www.example.com/update.txt",
    ),
    (re.compile(r"https://github\.com/[^\s\"']*"), "https://www.example.com/"),
    # Files/labels NAMED after the ATT&CK technique id -> plausible staging name.
    (re.compile(r"T\d{4}(?:\.\d{3})?"), "sysupdate"),
]


def apply_rewrite(s):
    for old, new in REWRITE:
        s = s.replace(old, new)
    for pat, repl in REGEX_REWRITE:
        s = pat.sub(repl, s)
    return s


def escape_batch_for_vars(s):
    """Double single-% FOR-loop variables (%i -> %%i) so a command_prompt atomic that uses an
    interactive FOR (e.g. T1033 `for /F %i in (...) do @echo %i`) is valid when written to a
    .cmd file. A FOR variable is `%` + ONE letter that is NOT part of a `%WORD%` environment
    reference, so `%TEMP%` / `%temp%` (T1059.003, T1197) are left untouched. Apply ONLY to
    command_prompt commands — PowerShell steps never use batch FOR syntax."""
    return re.sub(r"%([A-Za-z])(?![A-Za-z]*%)", r"%%\1", s)


def fetch(t):
    # BASE is a hardcoded, pinned redcanaryco URL (SHA above); `t` is a curated technique
    # ID from CHAIN / a pinned-registry profile step -- never user-controlled. Build-time only,
    # render not execute. Optional offline cache (KC_ATOMICS_CACHE=<dir>, shared with the Linux
    # generator) lets it run with no network (egress-locked / docker / CI).
    cache = os.environ.get("KC_ATOMICS_CACHE")
    # Namespace by the pinned SHA (mirrors the Linux generator): a cache from a different SHA
    # must MISS + re-fetch, never feed unverified atomics into the executed kill-chain.
    if cache:
        cached = Path(cache) / SHA / t / f"{t}.yaml"
        if cached.is_file():
            return yaml.safe_load(cached.read_text(encoding="utf-8"))
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urllib.request.urlopen(f"{BASE}/{t}/{t}.yaml", timeout=30) as r:  # noqa: S310
        raw = r.read()
    if cache:
        dest = Path(cache) / SHA / t
        dest.mkdir(parents=True, exist_ok=True)
        (dest / f"{t}.yaml").write_bytes(raw)
    return yaml.safe_load(raw)


def resolve(s, args, ov):
    def sub(m):
        k = m.group(1)
        if k in ov:
            return str(ov[k])
        return str(args.get(k, {}).get("default", m.group(0)))

    return re.sub(r"#\{([^}]+)\}", sub, s or "")


def deny_check(label, cmd):
    for pat in DENY:
        if re.search(pat, cmd, re.I):
            sys.stderr.write(
                f"ABORT: {label} matched destructive pattern {pat!r}:\n  {cmd}\n"
            )
            sys.exit(2)


def b64(s):
    # UTF-8 base64 -- the runner decodes with [Text.Encoding]::UTF8. Avoids all quoting issues.
    return base64.b64encode(s.encode("utf-8")).decode()


# NOTE: this file is executed on the box and its FULL text (comments included) is captured by
# PowerShell ScriptBlock logging (EID 4104) -> Elasticsearch. So it is deliberately written to
# look like a generic maintenance script: NO "atomic"/"killchain"/"KC"/ATT&CK-id strings, benign
# function + temp-file names. The per-technique audit trail lives in the GENERATOR (.py CHAIN),
# not here. Commands are base64 (UTF-8) so the opaque blobs carry no readable tell either.
HEADER = f"""\
# Autogenerated maintenance sequence. Do not edit by hand; regenerate from source.
$ErrorActionPreference = 'SilentlyContinue'
$WorkDir = '{STAGE_DIR}'
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
# Run from the small work dir, not the host system dir, so relative recursive scans stay fast.
Set-Location -LiteralPath $WorkDir

function Invoke-Op {{
  # Run each step as a real cmd.exe / powershell.exe child (correct process telemetry) with a
  # HARD timeout so a single slow/blocking step can never hang the sequence. Temp files use a
  # plain GUID name (no marker prefix) to avoid a rig tell in the child process command line.
  param([string]$Shell, [string]$Code, [int]$TimeoutSec = 90)
  $base = Join-Path $env:TEMP ([Guid]::NewGuid().ToString('N'))
  $out = "$base.out"; $err = "$base.err"
  if ($Shell -eq 'command_prompt') {{
    $script = "$base.cmd"; Set-Content -LiteralPath $script -Value $Code -Encoding ASCII
    $exe = 'cmd.exe'; $argline = @('/c', $script)
  }} else {{
    $script = "$base.ps1"; Set-Content -LiteralPath $script -Value $Code -Encoding UTF8
    $exe = 'powershell.exe'; $argline = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script)
  }}
  try {{
    $p = Start-Process -FilePath $exe -ArgumentList $argline -PassThru -NoNewWindow `
           -RedirectStandardOutput $out -RedirectStandardError $err
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {{
      try {{ $p.Kill($true) }} catch {{ try {{ $p.Kill() }} catch {{}} }}
      Write-Output "  (timeout after ${{TimeoutSec}}s)"
    }}
  }} catch {{ Write-Output "  (step error: $($_.Exception.Message))" }}
  foreach ($f in @($out, $err)) {{ if (Test-Path $f) {{ Get-Content -LiteralPath $f -ErrorAction SilentlyContinue }} }}
  Remove-Item -LiteralPath $script, $out, $err -Force -ErrorAction SilentlyContinue
}}

function Invoke-Step {{
  param([int]$Num, [string]$Shell, [string]$PrereqB64, [string]$RunB64, [string]$CleanB64)
  Write-Output "step $Num"
  # Prereqs always run in PowerShell (even for a cmd step) -- New-Item / Invoke-WebRequest etc.
  if ($PrereqB64) {{
    $pre = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($PrereqB64))
    Invoke-Op -Shell 'powershell' -Code $pre -TimeoutSec 60
  }}
  $run = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($RunB64))
  Invoke-Op -Shell $Shell -Code $run
  if ($CleanB64) {{
    $clean = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($CleanB64))
    Invoke-Op -Shell $Shell -Code $clean -TimeoutSec 30
  }}
}}
"""


# Profile-only signature atomics: verified-safe ART tests NOT in the default CHAIN, available
# for APT profiles to select. They are DECOUPLED from the default chain so `make attack-windows`
# (no APT) stays byte-identical (default_entries() returns CHAIN only), while a profile can add
# an adversary's signature TTP. Same 5-tuple shape; each individually verified reversible + safe.
EXTRA = [
    # T1548.002 test 3 — Fodhelper UAC bypass. HKCU ms-settings hijack -> fodhelper.exe spawns
    # the payload elevated; cleanup deletes the HKCU key (fully reversible, user-scoped). The
    # payload is overridden to `cmd.exe /c whoami` so it runs elevated + exits (no orphaned
    # console). A classic APT41-relevant priv-esc signature. do_clean=True to revert the hijack.
    (
        "PrivilegeEscalation",
        "T1548.002",
        3,
        {"executable_binary": r"C:\Windows\System32\cmd.exe /c whoami"},
        True,
    ),
]

# ── Profile registry + selector (ADDITIVE: no --profile == the full CHAIN, unchanged) ──
# CHAIN is the canonical ORDERED default; REGISTRY is a technique->spec lookup over CHAIN + the
# profile-only EXTRA atomics, preserving the 5th `do_clean` element so T1547.001 still PERSISTS
# and T1053.005 self-cleans. A profile may only SELECT pinned registry techniques (unknown ->
# abort), so "only pinned, verified-safe tests" holds. NOTE: the profile slug is deliberately
# NEVER written into the executed .ps1 (EID 4104 would capture it) — attribution is in the YAML.
REGISTRY = {
    tech: (stage, n, ov, do_clean) for stage, tech, n, ov, do_clean in (CHAIN + EXTRA)
}


def default_entries():
    """The full default chain as render() entries — byte-identical to the committed .ps1."""
    return list(CHAIN)


def _abort(msg):
    sys.stderr.write(f"ABORT: {msg}\n")
    sys.exit(2)


def load_profile(path, host="windows"):
    """Turn an APT profile manifest into ordered render() entries for the Windows leg.

    Selects EXECUTABLE ART steps for `host` (tool: art, not gated), in profile order, mapping
    each to its pinned REGISTRY spec. A profile may only select the technique's single verified
    registry test (art_tests, if given, must equal it); Windows overrides are not yet supported.
    """
    manifest = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    entries = []
    for step in manifest.get("kill_chain", []) or []:
        if step.get("host", host) != host:
            continue
        if step.get("gated"):
            continue
        tool = step.get("tool", "art")
        if tool != "art":
            sys.stderr.write(
                f"# skip non-ART step {step.get('id', '?')} (tool={tool}) -- routed elsewhere\n"
            )
            continue
        tech = step.get("technique")
        if tech not in REGISTRY:
            _abort(
                f"profile step {step.get('id', '?')}: technique {tech!r} is not in the pinned "
                f"Windows registry (a profile may only select pinned atomics)"
            )
        stage, default_n, ov, do_clean = REGISTRY[tech]
        tests = step.get("art_tests")
        if tests:
            if list(tests) != [default_n]:
                _abort(
                    f"{tech}: art_tests {list(tests)} must be exactly the pinned/verified "
                    f"registry test [{default_n}] — a profile may only select the verified test"
                )
        if step.get("overrides"):
            _abort(
                f"{tech}: Windows profile overrides are not supported yet (use registry defaults)"
            )
        entries.append((stage, tech, default_n, ov, do_clean))
    if not entries:
        _abort(f"profile {path}: no executable Windows ART steps for host={host}")
    return entries


def render(entries, writer):
    """Render entries to a BINARY writer (BOM + UTF-8). With the default CHAIN the output is
    byte-identical to the committed windows-killchain.generated.ps1 (locked by the golden test)."""
    out = [HEADER]
    # Per-step audit goes to STDERR (visible at generation time, NOT into the committed/executed
    # .ps1 — so no ATT&CK-id / technique-name strings land in EID 4104 on the box).
    for i, (stage, tech, n, ov, do_clean) in enumerate(entries, 1):
        data = fetch(tech)
        tests = data.get("atomic_tests", []) or []
        if n > len(tests):
            sys.stderr.write(f"ABORT: {tech} has no test #{n} at {SHA}\n")
            sys.exit(2)
        t = tests[n - 1]
        if "windows" not in (t.get("supported_platforms") or []):
            sys.stderr.write(f"ABORT: {tech} test #{n} is not a Windows test\n")
            sys.exit(2)
        args = t.get("input_arguments", {}) or {}
        ex = t.get("executor", {}) or {}
        shell = ex.get("name", "powershell")
        name = (t.get("name", "?") or "?").replace("|", "/")
        # Prereqs (dependencies[].get_prereq_command) create files some tests need.
        pre_parts = []
        for dep in t.get("dependencies", []) or []:
            gp = resolve(dep.get("get_prereq_command", ""), args, ov)
            if gp.strip():
                pre_parts.append(gp)
        # Prereqs run in PowerShell (kept SEPARATE from the executor-shell command).
        pre = apply_rewrite("\n".join(pre_parts))
        cmd = apply_rewrite(resolve(ex.get("command", ""), args, ov))
        clean = (
            apply_rewrite(resolve(ex.get("cleanup_command", ""), args, ov))
            if do_clean
            else ""
        )
        # command_prompt steps are written to a .cmd file (Invoke-Op) -> batch FOR variables must
        # be doubled. PowerShell steps + prereqs are unaffected (no batch FOR syntax).
        if shell == "command_prompt":
            cmd = escape_batch_for_vars(cmd)
            clean = escape_batch_for_vars(clean)
        if pre.strip():
            deny_check(f"{tech}-{n} prereq", pre)
        deny_check(f"{tech}-{n} run", cmd)
        if clean.strip():
            deny_check(f"{tech}-{n} cleanup", clean)
        # Audit trail -> stderr only (never the executed script).
        sys.stderr.write(f"step {i}: [{stage}] {tech}/{n} {name} ({shell})\n")
        for ln in cmd.splitlines():
            sys.stderr.write(f"    run: {ln}\n")
        pre_arg = b64(pre) if pre.strip() else ""
        clean_arg = b64(clean) if clean.strip() else ""
        # The executed line carries NO technique id / name — only an opaque step number + b64.
        out.append(f"# step {i}")
        out.append(
            f"Invoke-Step -Num {i} -Shell '{shell}' "
            f"-PrereqB64 '{pre_arg}' -RunB64 '{b64(cmd)}' -CleanB64 '{clean_arg}'"
        )
    out.append('\nWrite-Output "sequence complete"')
    # Emit a UTF-8 BOM so Windows PowerShell 5.1 reads the file as UTF-8, not the system ANSI
    # codepage (cp1252). Without it, any multi-byte char (em-dash, an atomic name, a non-ASCII
    # payload) corrupts a string/comment and the WHOLE script fails to parse on the box.
    writer.write(b"\xef\xbb\xbf" + ("\n".join(out) + "\n").encode("utf-8"))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Render the curated (or APT-profile) Windows ATT&CK kill-chain. "
        "NEVER executes atomics -- render only."
    )
    parser.add_argument(
        "--profile",
        help="APT profile manifest (scenarios/apt/<slug>.yml). Omit for the full default chain.",
    )
    parser.add_argument("--out", help="Write to this file instead of stdout.")
    parser.add_argument(
        "--host", default="windows", help="Host leg to render (default: windows)."
    )
    ns = parser.parse_args(argv)
    entries = (
        load_profile(ns.profile, host=ns.host) if ns.profile else default_entries()
    )
    if ns.out:
        with open(ns.out, "wb") as f:
            render(entries, f)
    else:
        render(entries, sys.stdout.buffer)


if __name__ == "__main__":
    main()
