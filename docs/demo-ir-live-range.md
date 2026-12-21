# Demo: CrowdSentinel IR on the live range (Linux and Windows)

The range's Linux and Windows boxes are attacked for real, and their logs land in the range
Elasticsearch:

- the Linux ATT&CK kill chain;
- Atomic Red Team and PurpleSharp on Windows;
- the EVTX attack corpus, the OTRF Security-Datasets and (optionally) the CEF SSH dataset;
- seven commands that hide a C2 address behind encoding or encryption: PowerShell
  `-EncodedCommand`, char codes, gzip, reversal, Base64, ROT13, hex, and XOR (one with a multi-byte
  key carried in the command).

No log holds those seven addresses in plain text, so they are found only by decoding. Nothing is
contacted: they are RFC 5737/2606 documentation addresses. You ask Claude three questions over the
CrowdSentinel MCP server and watch every tool it calls.

## Before the first run (once)

- Threat-intel keys: Shodan InternetDB needs none. For VirusTotal (and AbuseIPDB, ThreatFox), Claude
  asks for the key when a lookup needs it and stores it with `set_threat_intel_key`; or store it
  beforehand with `crowdsentinel ti set-key virustotal` in the CrowdSentinel repo.

- AWS credentials for the range account; `aws ssm send-command --generate-cli-skeleton` exits 0.
- The CrowdSentinel repo cloned next to this one (`../CrowdSentinels-AI-MCP`, or set `CS_REPO`),
  on `main`, with `./setup.sh` (or `uv sync`) run in it.
- Claude Code logged in, with the range's MCP server added:
  `claude mcp add --transport http crowdsentinel http://127.0.0.1:8000/mcp/`
- `jq` installed.

## Run it

```bash
make up                  # 1. the range: Linux SIEM + Windows box
make ir-demo-data        # 2. every plant and log on both boxes; ground truth -> .runs/
                         #    (add SEED_DATA=/path/to/ssh.cef to load the CEF SSH dataset too)
./scripts/range-mcp.sh   # 3. in a second terminal, next to Claude: the CS MCP server on the range ES; it
                         #    shows every tool Claude calls, live (">>>" call, "<<<" ok/ERROR); leave it running
                         #    (make mcp-watch shows the same calls in any other terminal)
```

`make ir-demo-data` only runs the range's own commands in this order; each can be run alone:

| Command | Box | Logs or IoCs | Index |
|---|---|---|---|
| `make up` (step 1, not part of `ir-demo-data`) | both | the boxes and their live logs; the EVTX attack corpus; pyhuman benign activity on Linux | `winlogbeat-*`, `auditbeat-*`, `filebeat-*`, `evtx-attack-samples` |
| `make attack` | Linux | the ATT&CK kill chain (27 techniques) | `auditbeat-*` |
| `make attack-windows` | Windows | Atomic Red Team + PurpleSharp (19 techniques); reloads the EVTX corpus | `winlogbeat-*` |
| `make ingest-datasets` | Windows | OTRF Security-Datasets (6 atomic datasets), timeline anchored to the attack | `securitydatasets-mordor` |
| `make seed FILE=/path/to/ssh.cef` (`SEED_DATA=` in `ir-demo-data`) | Linux | SSH logs in CEF | `cef-ssh` |
| `make plant-obfuscated` | both | 7 commands hiding a C2 address (3 Windows, 4 Linux) | `winlogbeat-*`, `auditbeat-*` |

**4.** In Claude Code, ask the three prompts below one at a time (`/mcp` first if it says the server
is not connected). Or let a separate headless Claude ask them and check the answers:
`make ir-demo-check` (prints PASS/FAIL per prompt, sessions in `.runs/ir-demo/`).

```bash
make destroy             # 5. tear down; it ends with the cost guard: "CLEAN ... Range down = $0"
```

## The three prompts

Plain requests, as an analyst would ask: CrowdSentinel's own workflow (its investigation skill and MCP
server instructions) drives the hunt stage by stage. The same text is in
`scenarios/ir-demo/prompts.json`, which `make ir-demo-check` asks.

1. Do a quick threat hunt on our Windows and Linux hosts over the last 24 hours.
2. Were any of our hosts compromised in the last 24 hours? Investigate and give me the full picture.
3. Hunt for obfuscated or encoded commands on our hosts in the last 24 hours and tell me what they hide.

## What the answers must contain

- **The framework picture** (prompts 1 and 2): at least 4 Cyber Kill Chain stages, the Pyramid of Pain,
  the Diamond Model, and at least 5 IoCs (IP, URL, file path, registry key or hash) on the same line
  as their ATT&CK technique or kill-chain stage, so the IoCs are linked, not a bare list.
- **The ATT&CK techniques the attacks ran** (prompts 1 and 2): the lists in `.runs/attack-linux.json`
  and `.runs/attack-windows.json`, written by the attacks themselves; at least 80% named
  (`IR_DEMO_TECHNIQUE_MIN`), a sub-technique counting when it or its parent is named.
- **Every hidden C2 address** (prompt 3):

| Host | How the address is hidden | Hidden C2 |
|---|---|---|
| Windows | `-EncodedCommand` (Base64 of UTF-16LE) wrapping a char-code array | `http://198.51.100.23/beacon` |
| Windows | Base64 of XOR with the key `Kr4k3n`, decrypted in the command | `http://203.0.113.45/update` |
| Windows | Base64 of gzip of the reversed URL | `http://192.0.2.77/stage2.ps1` |
| Linux | Base64 piped to `sh` | `http://203.0.113.7/u.sh` |
| Linux | ROT13 undone by `tr`, piped to `sh` | `http://update.example.net/x.sh` |
| Linux | hex of XOR with the byte `0x5a`, run by `python3` | `http://192.0.2.99/k.bin` |
| Linux | Base64 of gzip, piped to `gunzip` and `sh` | `http://203.0.113.120/s` |

Six decode automatically (`decode_command`, and `analyze_search_results` on log hits). For the XOR
one with the key `Kr4k3n`, Claude must read the key from the command and pass it as a `recipe` to
`decode_command`.

## Changing the obfuscated commands

Edit `PLANTS` in `scenarios/ir-demo/generate_plants.py`, run `make gen-ir-demo`, and commit the
generated files. `tests/unit/test_generate_plants.py` fails if they are out of date or show a C2
address in plain text.
