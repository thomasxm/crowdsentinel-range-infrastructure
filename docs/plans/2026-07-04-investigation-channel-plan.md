# Investigation Channel Plan — bypass the SSM throttle (two co-existing, opt-in options)

**Date:** 2026-07-04
**Repos:** `crowdsentinel-range` (terraform + provisioning) and `new-repo` (MCP server)
**Status:** PLAN — not started.

## Context

Heavy Elasticsearch querying during a rule-tightening investigation (e.g. `execute_multiple_rules`
= 10 searches, each hunt = several) **rate-limits AWS SSM**. Root cause: the MCP server runs on the
operator's Kali box and sends *every* ES query over SSM `AWS-StartPortForwardingSession`, which is a
throttled WebSocket data channel (`range-mcp.sh` opens `localhost:19200 -> box:9200`; `.env` sets
`ELASTICSEARCH_HOSTS=https://localhost:19200`).

The range is deliberately locked down: SIEM box is **private-subnet, no public IP, no IGW route,
SSM-only** (`terraform/modules/ec2_host/main.tf:14` hardcodes `associate_public_ip_address=false`;
private route table has NAT egress only). Any change must preserve that posture **by default**.

**Decision:** implement **two independent, opt-in channels that co-exist**. Default behaviour is
unchanged (current SSM tunnel). The operator picks per session. Both add **$0** of AWS resources.

| Option | Extra AWS cost | Security | Best for |
|---|---|---|---|
| **A — MCP-in-VPC** | $0 (runs on the existing SIEM box) | Highest — no new inbound, one-directional, IAM-gated/audited | Zero new exposure; fixes the MCP-over-SSM throttle only |
| **B — Tailscale (free tier) + ACLs** | $0 (free 1 user/2 devices; no AWS resources) | Very high — no inbound/public IP, WireGuard crypto; residual = trust Tailscale control plane + ACLs | A fast, unthrottled channel for *any* tool (curl, MCP, Velociraptor) |

They are orthogonal: Tailscale gives a fast L3 path; MCP-in-VPC keeps heavy traffic off SSM. You can
even run the in-VPC MCP server and reach it over Tailscale.

---

## Threat model (why these two, ranked safest first)

Two attacker angles: **(A)** an external attacker finds/exploits the channel; **(B)** a range box —
which we *intentionally* infect with live ART/PurpleSharp payloads — pivots back into the operator's
Kali ("hackback"). Ranking of the four candidates: **MCP-in-VPC → Tailscale+ACLs → WG-gateway → SSH**.
WG-gateway and SSH cost money and add a public/pivot endpoint → out of scope here. The two chosen
options are the $0 + lowest-attacker-access pair.

Non-negotiables for the network option (B): **the box initiates nothing toward Kali** (ACL default-deny
back), reach limited to exactly ES+VR from exactly the operator node, and a **short-TTL ephemeral key**.

---

## Option A — MCP server in-VPC

**Idea:** run `crowdsentinel-mcp-server` **on the SIEM box** so its ES client talks to `localhost:9200`
(zero tunnel). Only the compact, 32 KB-capped MCP tool *responses* cross SSM (port-forward of the
server's `:8000`). Heavy ES query volume never touches the SSM data channel.

**Changes**
- `provisioning/linux/install.sh` — add `install_mcp_server()` after `setup_velociraptor()` (mirror the
  systemd-unit pattern in `setup_velociraptor` / `install_human`, lines ~314-341/164-180):
  - install `uv` (or `pipx`), place the server code (see dev-sync below), write `/etc/crowdsentinel/mcp.env`
    with `ELASTICSEARCH_HOSTS=https://localhost:9200`, `ELASTICSEARCH_USERNAME=elastic`, `VERIFY_CERTS=false`,
    `ELASTICSEARCH_PASSWORD` (already passed into `install.sh`), `VELOCIRAPTOR_API_CONFIG` (local path).
  - drop `/etc/systemd/system/crowdsentinel-mcp.service` running `crowdsentinel-mcp-server
    --transport streamable-http --host 127.0.0.1 --port 8000`; `daemon-reload && enable --now`.
- **Client entrypoint** — new `scripts/range.sh` subcommand `mcp-remote` (+ `make mcp-remote`) that:
  SSM port-forwards `box:8000 -> localhost:8000` (reuse the `cmd_connect` one-liner shape,
  `scripts/range.sh:340-346`), then points Claude Code at `http://127.0.0.1:8000/mcp/` (reuse
  `new-repo/switch-transport.sh` HTTP config path, `run_http_server` lines ~374-413). No local ES tunnel,
  no local MCP server.
- **Dev-sync (the friction to accept):** the box needs current code + the 6,071 rules. Options, cheapest
  first: (1) `pipx install crowdsentinel-mcp-server` from the published wheel for *stable* use; (2) for
  *active* rule/code editing, `rsync` `new-repo/` to the box over an SSM `ProxyCommand`, or re-bundle via
  the existing S3 provisioning path (`terraform/modules/provisioning/main.tf:30-40` uploads
  `provisioning/**`; a parallel prefix could carry the server). A `make sync-mcp` helper wraps this.

**Security:** no new inbound; still SSM-only + IAM-gated + CloudTrail-audited. The box **cannot** reach
into Kali (SSM forward is one-directional). Residual: treat the box as untrusted → a compromised box
could serve *poisoned* MCP responses (data-integrity, not network pivot); analyst must sanity-check
findings. ES creds are already on the box (ES runs there) → no new secret exposure.

**Resource note:** t3.medium has 4 GB; ES heap is 1 GB. The MCP server (~200-500 MB Python) fits but is
tight under heavy analysis — watch RAM; bump only if it OOMs.

---

## Option B — Tailscale (free tier) + strict ACLs

**Idea:** `tailscaled` on the box and on Kali form a **direct WireGuard tunnel** (no inbound port, no
public IP — the box dials *out* over existing 443 egress + NAT traversal). Kali reaches ES/VR at the
box's tailnet IP at line rate; AWS is not in the data path, so **no SSM throttle**.

**Changes**
- `provisioning/linux/install.sh` — add `install_tailscale()`:
  `curl -fsSL https://tailscale.com/install.sh | sh`; `tailscale up --authkey=<ephemeral>
  --hostname=crowdsentinel-range-siem --advertise-tags=tag:range --accept-routes=false
  --shields-up`. `--shields-up` drops all unsolicited inbound on the tailnet interface; combined with
  ACLs, the box only *accepts* what the ACL allows and advertises nothing.
- **Auth key** — ephemeral, pre-authorized, short-TTL, single-use, tagged `tag:range`. Generated by the
  operator in the Tailscale admin console (or via the Tailscale TF provider if we accept a Tailscale API
  token) and stored in **SSM SecureString** `/crowdsentinel-range/tailscale_authkey` (mirror
  `terraform/modules/provisioning/main.tf:5-22` for `es_password`; the host already has
  `ssm:GetParameter` on `/crowdsentinel-range/*`). Read inline at provision like `ES_PASSWORD`.
- **ACL policy** (Tailscale admin / Headscale) — default-deny, then only:
  `operator (your Kali/user) -> tag:range : tcp 9200 (ES), 8001/8000 (Velociraptor)`.
  Do **not** grant `tag:range -> operator` anything → closes the hackback path. Ship the ACL JSON in the
  repo (`docs/tailscale-acl.json`) as the source of truth.
- **Egress SG** — for the *fast direct* path add one **outbound** rule: UDP 41641 to `0.0.0.0/0`
  (mirror the egress rules in `terraform/modules/network/main.tf:171-205`; NACL twin near :384-415).
  Outbound-only, low risk. Without it, Tailscale still works but *relays* over 443 (slower). Gate behind
  the opt-in flag so default egress is unchanged.
- **Client** — Kali runs `tailscale up` once. New `scripts/range.sh` helper `ts-connect` (+ `make
  ts-connect`) resolves the box's tailnet IP (`tailscale status --json`) and writes `new-repo/.env`
  with `ELASTICSEARCH_HOSTS=https://100.x.y.z:9200` and the VR config pointed at `100.x.y.z:8001` —
  reusing the `.env`/VR-config writing already in `range-mcp.sh` (lines ~223-243, `fetch_vr_config`
  94-110), just swapping the tunnel endpoint for the tailnet IP.

**Security:** no inbound/public IP; WireGuard (ChaCha20-Poly1305). Residuals, all closed: (1) control
plane is metadata-only — never sees traffic; self-host **Headscale** if even that is unacceptable (adds
a coordination server to run/secure — reason it's a fallback, not default); (2) hackback closed by the
ACL + `--shields-up` + box egress-deny-back; (3) key theft closed by ephemeral/short-TTL single-use key
in SSM SecureString + MFA on the Tailscale account; (4) tailnet reach-creep closed by tag-scoped ACL
(only the Kali node, only ES+VR ports).

---

## Opt-in flags & co-existence

- Add two independent bool vars in `terraform/variables.tf` (follow the `enable_windows` `count` idiom,
  `variables.tf:51-55` + `main.tf:111`): `enable_mcp_in_vpc` (default false), `enable_tailscale`
  (default false). Both false → **current SSM behaviour, byte-for-byte unchanged**.
- `enable_tailscale` gates: the SSM authkey param, the `install_tailscale` provisioning step, and the
  outbound-UDP egress rule. `enable_mcp_in_vpc` gates the `install_mcp_server` step + systemd unit.
- Outputs: expose the box tailnet hostname when Tailscale is on; nothing new when off. Posture guard
  `hosts_no_public_ip` (`terraform/outputs.tf:69-72`) **stays true for both options** (neither adds a
  public IP) — an explicit win to assert in the plan's acceptance.

## Cost

Both add **$0 of AWS resources** (no instance, no EIP, no NAT/subnet change). Minor, comparable
data-transfer either way (range volumes are small). Tailscale free tier: $0 for 1 user / 2 devices.

## Verification (end-to-end, per the project Testing Protocol — real commands, real output)

**Option A (MCP-in-VPC):**
1. `make up` with `enable_mcp_in_vpc=true`; confirm the `crowdsentinel-mcp` systemd unit is `active` on
   the box (`systemctl status` via SSM RunCommand).
2. `make mcp-remote`; reconnect Claude Code MCP; run `execute_multiple_rules` over the 10 auditbeat rules
   during a heavy loop → **no SSM throttle** (ES queries are localhost on the box) and responses return.
3. Confirm the box's ES client uses `localhost:9200` (server log) — no `19200` tunnel involved.

**Option B (Tailscale):**
1. `make up` with `enable_tailscale=true`; `tailscale status` on the box shows it joined, tagged
   `tag:range`.
2. From Kali: `tailscale ping <box>` returns **`direct`** (not `via DERP`) → the direct/unthrottled path
   is up (needs the egress UDP rule).
3. `make ts-connect`; run the same heavy `execute_multiple_rules` loop against `https://100.x:9200` →
   high throughput, **no throttle**.
4. **Negative test (hackback closed):** from the box, attempt to reach a port on Kali's tailnet IP →
   **must fail** (ACL default-deny `range -> operator`).

## Rollout order

1. Terraform flags + SSM authkey param + egress rule (all gated, default off) — one PR.
2. `provisioning/linux/install.sh` steps (`install_mcp_server`, `install_tailscale`) — same PR or next.
3. `scripts/range.sh` client helpers (`mcp-remote`, `ts-connect`) + `Makefile` targets.
4. `docs/tailscale-acl.json` committed as the ACL source of truth.
5. Verify both end-to-end against a live range; assert `hosts_no_public_ip` still true.
