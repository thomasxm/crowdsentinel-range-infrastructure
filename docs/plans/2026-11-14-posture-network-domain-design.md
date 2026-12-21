# CrowdSentinel Range — Posture Network Domain Design (Windows and Linux targets for posture)

> **Date:** 2026-11-14 (Linux targets 2026-11-15) · **Status:** Implemented
> (`terraform/posture-network-domain/`, `terraform/modules/network_domain_{vpc,iam}/`,
> `provisioning/posture/{windows,linux}/`, `scripts/posture_network_domain.sh`,
> `make posture-*`). Live runs: Windows 2026-11-14, Ubuntu 2026-11-15. Domain
> controller (`dc2022`) 2026-11-15.
> **Scope:** Disposable Windows and Ubuntu hosts on which CrowdSentinel's **posture**
> toolset (read-only scanning, vulnerability matching, patch planning) is tested over PSRP and
> SSH, as part of the range project, under the range's account, operator role, tags, state
> bucket, cost guard and verification pipeline.
> **Grounded in:** the range's `terraform/main.tf` composition, `modules/{network,iam,ec2_host}`,
> `scripts/range.sh` (`up`/`destroy`/fail-safe trap/SSM helpers), `scripts/cost-check.sh`,
> `terraform/tests/*.tftest.hcl` and `docs/codebase-structure-and-design-patterns.md`.

---

## 1. Why a network domain, not the range's hosts

The range and the posture toolset need opposite things from a host (the table compares the
Windows hosts; the range's Linux host is its SIEM, which is not a scan target either):

| | Range Windows box | Posture network domain targets |
|---|---|---|
| Purpose | Generate attack telemetry | Be *scanned*: credentials, transports, read-only collection |
| Host posture | Intentionally weak: Defender neutered, ART/PurpleSharp, planted vulnerabilities | Stock Windows, Defender on, nothing planted |
| Egress | NAT, port-restricted 80/443/53 to anywhere (tool downloads) | **None**: no IGW, no NAT, no route off the VPC |
| Remote management | SSM only | SSM port forwarding to WinRM/sshd bound to **127.0.0.1** in the guest |
| Needs the SIEM | Yes (Winlogbeat ships to it) | No |
| OS versions | Server 2022 | Server 2025 (PSRP + OpenSSH), 2022 (PSRP); Ubuntu 24.04 and 22.04 (SSH, scan + patch accounts) |

Putting posture's scan account, WinRM HTTPS and sshd on the range's deliberately weakened box
would mix the two postures the range keeps apart ("hosts weak, fence strong"), and would pay for
the SIEM (t3.large, NAT, ~15 min provisioning) on every posture test. The network domain is the
range's second fence: weaker hosts are never added to it, and its fence is stricter than the
range's because its hosts download nothing.

## 2. Why a second composition root (its own state)

`terraform/posture-network-domain/` is a root beside `terraform/`, with its own key
(`posture-network-domain/terraform.tfstate`) in the range's state bucket. One state for both would make
the network domain a set of flags on the range root; a posture deploy with `enable_siem=false` while the
range is up would then plan to destroy the range. Separate states make that impossible in both
directions. Everything else is shared: `modules/ec2_host`, the operator role, the `Project` tag,
the bucket, the cost guard, `make verify`.

## 3. Security model

The network domain's boundary, each line enforced by a test (`terraform/posture-network-domain/tests/
network_domain.tftest.hcl` mocked-plan contracts; `tests/unit/test_posture_network_domain.py` structural and
behavioural):

- **No path off the VPC.** No IGW, NAT, EIP, peering or transit attachment; the route table is
  declared `route = []`, so Terraform owns the route set as empty and removes any route added
  out of band. No public IPs (`ec2_host`).
- **No DNS tunnel.** The Route 53 Resolver answers every VPC host and resolves internet names, which
  a compromised host could use as a two-way tunnel. Route 53 Resolver DNS Firewall (fail-closed)
  allows only `amazonaws.com`, `*.compute.internal` and the VPC's reverse zone; everything else gets
  NXDOMAIN. Needs the operator role's `DeployNetworkDomainDnsFirewall` statement
  (`bootstrap/operator-role/create-operator-role.sh`, re-run once by an admin).
  `TF_VAR_enable_dns_firewall=false` turns it off with a loud warning; never leave it off.
- **No foreign accounts through the endpoints.** The SSM endpoint's policy admits only this
  account's principals, so a host cannot use another account's keys through it (for example to
  register as that account's managed instance and be driven from there).
- **No ingress.** The hosts' security group has no ingress rule; its only egress is TCP 443 to
  the SSM endpoints' security group. The subnet NACL admits only the VPC CIDR, both ways. The
  default SG is locked. Flow logs capture ALL traffic.
- **Loopback services.** The Windows bootstrap binds WinRM (HTTPS only; Basic off, unencrypted
  off, channel binding Strict) and sshd (key only, scan account only, no forwarding) to
  127.0.0.1, restricts HTTP.sys's listen list to 127.0.0.1, and disables their firewall rules.
  The Linux bootstrap binds sshd to 127.0.0.1 (keys only, posture's accounts only,
  `DisableForwarding`, keys in root-owned files with `restrict`) and then check the listening
  sockets. The only way in is an SSM port-forwarding session, which only principals allowed
  `ssm:StartSession` on `Project=crowdsentinel-range` instances in this account can open (the
  operator role).
- **No metadata for posture's accounts.** Windows: a Windows Firewall rule per account SID.
  Linux: an nftables rule by uid (`posture-imds-block.service`, re-applied at boot). SYSTEM / root, which runs
  the SSM agent, is unaffected: with the instance role's credentials an account could read Run
  Command traffic and forge what `posture-pin` fetches. The Linux patch account has NOPASSWD sudo,
  so it is root in effect: its key is as sensitive as root on those hosts.
- **Least privilege.** Instance profile = the SSM control channel (the documented `Resource "*"`
  AWS requires) + `ssm:GetParameter` on `/crowdsentinel-range/posture-network-domain/*`; not the
  managed `AmazonSSMManagedInstanceCore`. The Windows scan account is a standard local user in
  Remote Management Users, never an administrator; the Linux scan accounts are
  unprivileged. IMDSv2 required, volumes encrypted.
- **Images from their publishers only.** Windows from `amazon`, Ubuntu from Canonical
  (099720109477): a marketplace look-alike with
  the same name is never matched. Old images on purpose (they stay unpatched with no internet).
- **Trust without TOFU.** `posture-pin` fetches each WinRM certificate (SAN `IP:127.0.0.1`) and
  each sshd host key over SSM Run Command (an authenticated channel to the instance), never
  through the tunnel, and writes `.posture-network-domain/known_hosts` (`[127.0.0.1]:<port> <key>` per
  SSH forward), so CrowdSentinel's first connection is already pinned. Pins are forgotten before
  each pin and on `posture-down`: a later host on the same port is never trusted with an old key.
- **No pivot to the operator.** Port forwards are client-initiated and listen on the operator's
  127.0.0.1; a network domain host cannot open a connection to the operator machine.

## 4. Lifecycle and cost

| Command | Does |
|---|---|
| `make posture-up` | apply, provision every target (SSM Run Command: `provisioning/posture/windows/bootstrap.ps1`, `linux/bootstrap.sh`), pin, arm the backstop. **Fail-safe** like `make up`: any failure destroys the network domain (`KEEP_ON_FAIL=1` keeps it). Needs `POSTURE_SCAN_PUBKEY` (posture's scan key); `POSTURE_PATCH_PUBKEY` adds the Linux patch account; `POSTURE_TARGETS=ubuntu2404,ubuntu2204` deploys only those. |
| `make posture-connect` / `posture-disconnect` | SSM port forwards: 127.0.0.1:15986 (win2025 PSRP), :2322 (win2025 SSH), :25986 (win2022 PSRP), :35986 (dc2022 PSRP), :2324 (ubuntu2404), :2325 (ubuntu2204) |
| `make posture-pin` / `posture-provision` | re-fetch pins / re-run the bootstrap |
| `make posture-plant` | optional lab fixtures on every target that is up (`provisioning/posture/{linux/plant.sh,windows/plant.ps1}`) |

Since 2026-11-24 `ubuntu2404` runs on the operator's machine by default (`POSTURE_LINUX=local`: a
Docker container on the same 127.0.0.1:2324, `scripts/posture_local_linux.sh`); `POSTURE_LINUX=aws`
deploys it here as below. README "The Linux box runs locally by default" has the trade-offs.
| `make posture-status` | what is deployed, tunnels, backstop timer |
| `make posture-down` | disconnect, destroy, disarm the backstop, forget pins, network domain cost check (instances, VPC with its endpoints, parameter). It ignores `POSTURE_TARGETS` and destroys with no target selected (`enabled_targets = []`): a destroy removes everything in state anyway, and so no AMI is looked up and a pinned image deregistered since deploy cannot stop it. |
| `make destroy` | tears the network domain down first if deployed, then the range, then the global cost guard |

Three layers keep it from billing overnight: (1) `make posture-down` / `make destroy` (which tears
the network domain down first and never stops the range teardown on a network domain problem); (2) the
**backstop**: `posture-up` arms a `systemd --user` timer for a wall-clock time
`POSTURE_BACKSTOP_HOURS` ahead (default 8; `0` = none) that runs `posture-down`; `Persistent`, so a
suspend that spans it fires it on resume; it carries the AWS profile settings (not credentials held
only in environment variables). It is a transient unit: a reboot, or a logout without lingering,
drops it, and `make posture-status` then warns that the network domain is up with no backstop; (3) each
guest shuts itself down after `POSTURE_GUEST_STOP_HOURS` (default the backstop's hours, 8 when
that is 0). If (1) and (2) both fail, (3) stops the instances, but the SSM endpoints and volumes
keep billing, about USD 1/day, until `make posture-down`.
Running cost (eu-west-2, 2026-11): 3 interface endpoints ≈ USD 0.04/h, plus per target t3.medium
Windows ≈ USD 0.06/h, t3.small Ubuntu ≈ USD 0.02/h; all targets ≈ USD 0.24/h. A
Linux-only run (`POSTURE_TARGETS=ubuntu2404,ubuntu2204`) ≈ USD 0.08/h and deploys in ~6 min.
Deploy time (measured 2026-11-14): `make posture-up` 13.5 min: apply ~3 min, Windows boot and SSM
registration, then the bootstrap ~7 min per host (first load of AWS Tools for PowerShell for the
parameter read, a new certificate, WinRM and HTTP.sys restarts).

`win2022`, `ubuntu2404` and `ubuntu2204` (2025-09 images) are pinned to **older** images on purpose: with no internet they stay unpatched, so
CrowdSentinel's vulnerability scans have real missing updates to find. Publishers deregister old
AMIs eventually; when a lookup fails, pin the oldest still listed (`aws ec2 describe-images
--include-deprecated --owners amazon|099720109477 --filters Name=name,Values=...`).

### Linux bootstrap

| | Ubuntu (`linux/bootstrap.sh`, bash) |
|---|---|
| Scan account | `posture-scan`, key only (`restrict`), unprivileged |
| Patch account | `posture-patch`, key only, NOPASSWD sudo (only with `POSTURE_PATCH_PUBKEY`) |
| sshd | drop-in `sshd_config.d/00-posture-target.conf` (first value wins); Ubuntu 24.04's `ssh.socket` takes `ListenAddress` through its generator |
| Metadata block | nftables by uid, `posture-imds-block.service` |
| Safety stop | `posture-safety-stop.timer`, `OnBootSec` |
| Automatic updates | apt timers and periodic upgrades off (posture is what patches) |
| SSM agent | preinstalled (snap) |

### Domain controller (`dc2022`)

A target with `role = "dc"` (Windows only; Terraform refuses it elsewhere) is promoted to the
domain controller of a new lab forest, `domain_name` (default `posture.internal`, NetBIOS `POSTURE`;
validated as `<name>.internal`, a top-level domain ICANN reserves for private use, so never a real
domain; `.lab` was the first choice and is refused now: it is merely unused today), so CrowdSentinel's posture checks see a DC's role
(HardeningKitty's domain controller lists, plan P4) and AD has something to audit (P6).

- **Two runs, one command.** The first bootstrap run installs AD DS, promotes the server
  (`Install-ADDSForest -InstallDns -NoRebootOnCompletion`, its result checked: anything but
  `Success` fails the run), records the boot it promoted in (`promoted`), registers a startup task
  that arms the safety stop again at boot, cancels the pending stop (`shutdown /a`, so the SSM
  agent's reboot is not refused) and leaves a `reboot` marker; the
  provisioning wrapper then exits 3010, which makes the SSM agent reboot the instance and run the
  same command again (AWS's documented reboot handling for Run Command). The second run sees
  `DomainRole` 4/5, arms the safety stop, removes the startup task and continues. The wait for
  that command is 60 min, not 30. If the second run never comes (the agent does not return after
  the reboot), the startup task's stop still powers the instance off. A run that fails after
  promoting, in the same boot, only writes the marker again (no second promotion); a run in a later
  boot that still finds no DC fails ("the promotion did not take"), so nothing loops.
- **Status folder** (`C:\ProgramData\posture-target`): inheritance removed; SYSTEM and
  Administrators full, Users read. ProgramData lets Users create files, and the wrapper reboots on
  `reboot` and posture-pin trusts `ready`/`error.txt`: on a DC that would include the scan account.
- **Directory ports closed.** Promotion enables inbound rules for LDAP, Kerberos, DNS, SMB and RPC;
  the second run disables those rule groups. The security group admits nothing anyway; the DC
  serves only itself (traffic to its own addresses is loopback, which the firewall does not filter).
- **Scan account** is a domain user (local accounts do not survive promotion), member of the
  built-in domain-local `Remote Management Users` only, never an administrator; the metadata
  firewall rule names its domain SID. Enforced, not assumed: Terraform and the bootstrap refuse
  built-in names (administrator, guest, krbtgt, ...); an existing account with a built-in RID
  (500-502) or `adminCount=1` is refused before its password is touched; after the group add the
  account must be in Domain Users (primary) and Remote Management Users and nothing else, or the run
  fails. On a member server the same: no built-in RID, never in the local Administrators.
- **Audit account** (`audit_user`, default `posture-audit`): a second domain user, in the built-in
  Administrators group, never the scan account; its password is a SecureString under the network domain's
  path (only with a dc target) and `posture-pin` writes it to `.posture-network-domain/audit-password`
  (whole or not at all: a temporary file, then a rename; removed when no dc is deployed). Never a
  built-in account, the scan or the patch account (Terraform validation, again in the bootstrap).
  CrowdSentinel reads administrator-only settings with it (audit policy, user rights, security
  options, Defender ASR), read-only, as an opt-in per host (`posture_audit_user`,
  `posture_audit_password_file`). A domain account because WinRM gives it an elevated token: UAC
  remote restrictions filter local administrators over the network. Live 2026-11-15: 75
  administrator checks read and judged on the DC (45 failed, 30 passed), then torn down CLEAN.
- **Windows patch account** (`patch_user`, default `posture-patch`, the same name as the Linux
  targets' patch account): a third domain user, in the built-in Administrators group, never the scan
  or the audit account. On a domain controller that group administers the whole domain (replication
  and group-management rights): the account is effectively a domain administrator, acceptable in
  this lab only (the audit account is the same). The bootstrap refuses it as a built-in
  account, or when it is already a Domain, Enterprise or Schema Admin, before its password is
  touched. Its password is a SecureString under the network domain's
  path (only with a dc target), and `posture-pin` writes it to
  `.posture-network-domain/windows-patch-password` (whole or not at all). CrowdSentinel installs approved
  Windows updates with it (`posture remediate plan --layer os_patches`; `posture_patch_user`,
  `posture_patch_password_file`). The network domain has no route to Windows Update, so the update file
  comes from the Microsoft Update Catalog through CrowdSentinel's own copy over PSRP.
- **Lab certificate authority** (`adcs = true`, the default on `dc2022`; domain controllers only):
  the second run installs an Enterprise Root CA (`<NETBIOS>-LAB-CA`) and makes two of its default
  templates deliberately weak so CrowdSentinel's AD CS checks have something real to find:
  WebServer gets Domain Users enrolment and the Client Authentication EKU (ESC1, and ESC15 as a
  schema version 1 template), Machine gets Domain Users Write DACL (ESC4). An Enterprise CA and its
  templates need Enterprise Admins, which SYSTEM on a DC is not: a setup account
  (`posture-ca-setup`) with a random password that is never stored does the work. Its clean-up
  disables it first, then takes it out of Enterprise Admins (each step on its own, so one failure
  never skips the other), then reads the account back: still enabled, still in the group, or the
  group as its primary group stops the run, which then never reports ready. It runs first on every DC run, with or without the lab CA
  (a run killed mid-way is cleaned up by the next, before anything else changes), and again after
  the lab CA work in a `finally` (it runs even when the pipeline is stopped), keeping both reasons
  when the work and the clean-up both fail.
  A configured CA (CertSvc's `Active` value, not merely the installed role) is kept; the template
  rules are compared by SID (explicit Allow rules with every wanted right) and added once. Linux
  pwsh has no ACL types, so `Add-TemplateRule` is checked on a live DC, not in the harness. Lab
  only: never point it at a real domain.
- **DSRM password** (Directory Services Restore Mode) is a second `random_password` in an SSM
  SecureString under the network domain's path, made only when a `dc` target is deployed, destroyed with
  the network domain. PSRP only (no OpenSSH on the DC).
- **Tested without Windows:** `tests/unit/bootstrap_harness.ps1` runs the real bootstrap under
  pwsh against stand-ins for the Windows-only cmdlets and programs and reports what it called, in
  what order, and the files it left; `tests/unit/test_posture_network_domain.py` drives it through the
  promotion (once, again in the same boot, a later boot, a failed result), the startup safety
  stop, the status folder ACL and every account refusal. The provisioning wrapper and posture-pin
  are tested the same way against a stubbed `terraform output`: each output is checked against a
  pattern before it reaches the command run as SYSTEM.
- **Cost check** probes every secret the network domain may store (scan, DSRM, audit and Windows patch
  password), each "throttled or denied" counted as not gone.
- **Known limits (review 2026-11-15, accepted for a disposable lab):** all network domain hosts share one
  instance role, so SYSTEM/root on any of them can read the DSRM, audit and Windows patch passwords
  (the DC is unreachable from them: no ingress); with the lab CA (`adcs = true`, the default on
  `dc2022`) every domain user, the scan account included, can make itself a domain administrator
  through the deliberately weak templates (ESC1, ESC4): the "scan account is never an
  administrator" guarantee holds only with `adcs = false`, and the exposure stays inside the
  posture network domain's VPC (no ingress, no route out); turning `adcs` off on a deployed DC does not remove the CA
  or its templates (redeploy instead); the scan account, a domain user, can join up to 10 computers
  (`ms-DS-MachineAccountQuota` stays at the default on purpose: posture's AD layer should find it);
  targets are provisioned one after another (the DC first, ~15-60 min, while the others wait).
- **Live (2026-11-15, `POSTURE_TARGETS=dc2022`):** apply 34 resources; the one provisioning
  command ran 14:31-14:46 UTC: first run 14:31:45 (promotion), the agent's reboot, second run
  14:43:06; afterwards `DomainRole=5` (primary DC) of `posture.lab` (then the default),
  `ProductType=LanmanNT`, the
  scan account a domain user in `CN=Remote Management Users,CN=Builtin` only, `ready` and no
  `reboot` marker. CrowdSentinel over PSRP/NTLM as that domain user: check-access OK; the
  `config` layer chose HardeningKitty's Microsoft domain controller list (253 registry checks,
  206 failed, 47 passed, 75 need an administrator: on a DC `NTDS\Parameters` (LDAP signing,
  channel binding) is denied to a standard user, so CrowdSentinel counts those as not assessed);
  the CIS list with its DC rows: 348 checks; `os_packages`: 2472 missing fixes (KB5131090).
  Teardown 34 destroyed, cost-check CLEAN.

## 5. CrowdSentinel side

Inventory for the targets (paths from `make posture-pin`, all under `.posture-network-domain/`):

```yaml
windows:
  vars: {ansible_host: 127.0.0.1, ansible_user: posture-scan}
  hosts:
    win2025:
      ansible_connection: psrp
      ansible_port: 15986
      ansible_psrp_protocol: https
      ansible_psrp_auth: ntlm
      ansible_psrp_ca_cert: .posture-network-domain/win2025-winrm.pem
      ansible_password: "{{ lookup('ansible.builtin.file', '.posture-network-domain/scan-password') }}"
    win2025-ssh:
      ansible_connection: ssh
      ansible_port: 2322
      ansible_shell_type: powershell
      ansible_ssh_private_key_file: <posture's Windows scan key>
    win2022: {ansible_connection: psrp, ansible_port: 25986, ansible_psrp_protocol: https,
              ansible_psrp_auth: ntlm, ansible_psrp_ca_cert: .posture-network-domain/win2022-winrm.pem, ...}
```

Linux targets (all SSH, through the forwards on 127.0.0.1):

```yaml
network_domain_linux:
  vars:
    ansible_host: 127.0.0.1
    ansible_user: posture-scan
    ansible_ssh_private_key_file: <posture's scan key>
    ansible_python_interpreter: /usr/bin/python3
    posture_patch_user: posture-patch                         # with POSTURE_PATCH_PUBKEY
    posture_patch_private_key_file: <posture's patch key>
  hosts:
    ubuntu2404: {ansible_port: 2324}
    ubuntu2204: {ansible_port: 2325}
```

Append `.posture-network-domain/known_hosts` (every SSH forward, from `make posture-pin`) to posture's
`ssh/known_hosts`. The scope must include `127.0.0.0/8`. Windows hosts need the MSRC feed once:
`crowdsentinel posture data refresh --feed msrc`.

## 6. Lessons from the first run (2026-11-14)

- `AWS-StartPortForwardingSessionToRemoteHost` refuses `host=127.0.0.1` (agent safeguard); the
  plain `AWS-StartPortForwardingSession` forwards to the instance's own localhost.
- On Windows `localhost` resolves to `::1` first. HTTP.sys listened on `[::]:5986` with a
  certificate binding for 127.0.0.1 only, so forwarded connections arriving on `::1` were reset.
  `openssl s_client` then prints "Verify return code: 0 (ok)" **with no certificate received**:
  always check that a certificate actually arrived. Fix: `netsh http add iplisten 127.0.0.1`.
- Ansible's psrp plugin reads `ansible_psrp_ca_cert` (alias `ansible_psrp_cert_trust_path`);
  `ansible_psrp_ca_trust_path` is silently ignored.
- The operator role may not tag instance profiles: tag resources individually, never through
  provider `default_tags`.
- A non-administrator account on a network logon (WinRM, OpenSSH) is denied WMI
  (`Get-HotFix`, `Win32_OperatingSystem`) but reads the registry: OS build and UBR, the
  Uninstall keys, the CBS package list. CrowdSentinel's Windows collector reads the registry.
- CrowdSentinel `check-access` results on the first run: PSRP (2025, 2022) and OpenSSH (2025) OK
  in every output format; refused for a wrong certificate pin (even with inventory
  `cert_validation: ignore`), a changed host key and a wrong password.

### Ubuntu run (2026-11-15, `POSTURE_TARGETS=ubuntu2404,ubuntu2204`, DNS Firewall on)

- `make posture-up` took 5 min (33 resources; each Ubuntu bootstrap under a minute);
  `make posture-down` destroyed 33, network domain check and `scripts/cost-check.sh` CLEAN.
- Fence, checked as the scan account on both hosts: metadata refused at once, `example.com` gets
  no answer while `ssm.eu-west-2.amazonaws.com` resolves to its endpoint's private address, no
  route to the internet, sshd on 127.0.0.1:22 only, apt timers disabled, safety stop armed.
- Rehearse in a container first (CLAUDE.md): the Ubuntu 24.04/22.04 systemd containers caught
  that Ansible's default `ssh -tt` fails against keys with `restrict` ("PTY allocation request
  failed"); CrowdSentinel now never asks for a terminal. They also showed that the apt module needs
  `python3-apt` to simulate (the cloud images ship it).
- Collection over SSM forwarding is slow for many files: the binaries layer fetched ~42 files per
  host at ~4 s each (~9 min). The whole six-layer scan of the two hosts took ~40 min, most of it
  the controller matching ~90k package findings and those fetches. Run single layers for demos.
- Ubuntu 22.04's systemd 249 has no `systemd-analyze security --json`: CrowdSentinel now reads
  its table instead.
- A remediation plan is refused ("the simulation failed"): the images ship no apt package lists,
  and the network domain has no package source (by design, see §7).
- `posture-down` once aborted on `POSTURE_TARGETS: unbound variable` (`set -u`): fixed and
  covered by a test of the unset case. Tear down right after testing; the backstop is a net.

## 7. Non-goals

- No production directory: the domain controller (`dc2022`) is a throwaway lab forest
  (`posture.internal`), built and destroyed with the network domain.
- No internet path, ever: patch-installation tests (posture P4, and installing Ubuntu updates
  through the patch account) will use an offline update source added to the network domain, not NAT.
  Until then a remediation plan on a network domain host is expected to be refused for want of
  package metadata, which is itself a check that posture fails closed.
- Not a replacement for the range's Windows box: attack telemetry stays there.
