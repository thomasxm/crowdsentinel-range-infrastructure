# Vendored: MITRE `human` — `pyhuman` standalone agent

- **Source:** <https://github.com/mitre/human> (the MITRE Caldera `human` plugin)
- **Pinned commit:** `395e93cebe7a` (2026-05-27)
- **Vendored:** 2026-06-06
- **License:** MITRE Caldera is Apache-2.0; this plugin inherits it
  (see <https://github.com/mitre/caldera> for the project LICENSE/NOTICE).

Only the **standalone `pyhuman/` agent** is vendored. It runs without any Caldera server:

```text
python3 pyhuman/human.py --taskinterval <s> --clustersize <n> --taskgroupinterval <s>
```

Caldera's GUI merely generates that start command; it is not required at build or runtime.

**Removed** the desktop-only workflows (`ms_paint`, `open_office_calc`, `open_office_writer`) —
they drive GUI apps via `pyautogui` and crash on the headless range host. **Kept:** `browse_web`,
`browse_youtube`, `download_files`, `execute_command`, `google_search`, `spawn_shell`.

On the range box (`install.sh` → `install_human`): the agent runs in a venv under **xvfb**
(virtual display, since `webdriver_helper.py` launches Chrome non-headless) as a low-priv user via
**systemd**, producing benign baseline telemetry (Chrome + shell + web) captured by
auditbeat / sysmon-for-linux / filebeat.
