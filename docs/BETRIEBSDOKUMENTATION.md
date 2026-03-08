# Operations Documentation

## 1. Purpose and Scope
This document describes technical operation of the OLT/MSAN Lab Dashboard in `/opt/oltmon`.

The system monitors Huawei OLT/MSAN devices over SSH and exposes the data in a web UI.

## 2. Architecture (3 Parts)
The application is split into three operational parts:

1. Part 1 UI/API
- File: `part1_ui.py`
- Responsibility: Flask web server, API endpoints, manual poll trigger (`/api/poll`), data output (`/api/data`)

2. Part 2 OLT Data Collection
- File: `part2_olt.py`
- Responsibility: Polling and normalization of OLT data (boards, ONTs, optics, service ports, alarms)

3. Part 3 MSAN Data Collection
- File: `part3_msan.py`
- Responsibility: Polling and normalization of MSAN data (boards, DSL ports, line data, alarms)

Orchestration is implemented in `lab_dashboard.py`.

## 3. Prerequisites
- Linux system with `systemd`
- Python 3.10+
- Network connectivity to jump host and target devices
- SSH access to OLT/MSAN devices

Python dependencies:
- `flask>=3.0.0`
- `paramiko>=3.4.0`
- `PyYAML>=6.0.1`

## 4. Relevant Directory Structure
- `/opt/oltmon/lab_dashboard.py` (main/orchestration)
- `/opt/oltmon/part1_ui.py` (part 1)
- `/opt/oltmon/part2_olt.py` (part 2)
- `/opt/oltmon/part3_msan.py` (part 3)
- `/opt/oltmon/config.yaml` (runtime configuration)
- `/opt/oltmon/config.yaml.template` (sanitized template for users)
- `/opt/oltmon/oltmon.service` (service unit source)
- `/opt/oltmon/poll_cache.json` (last poll cache)
- `/opt/oltmon/lab_dashboard.log` (application log)

## 4.1 File Status and Naming Review
### Actively used at runtime
- `lab_dashboard.py`, `part1_ui.py`, `part2_olt.py`, `part3_msan.py`
- `config.yaml`
- `oltmon.service` (deployed to `/etc/systemd/system/oltmon.service`)
- `requirements.txt`
- Generated at runtime: `poll_cache.json`, `lab_dashboard.log*`, `__pycache__/`

### Actively used for support/docs
- `docs/BETRIEBSDOKUMENTATION.md`, `docs/USERDOKUMENTATION.md`
- `config.yaml.template`
- `live_samples/*` (parser and troubleshooting reference, not runtime-critical)

### Not used at runtime
- `archive/*` (backup/history files moved out of project root)
- `.claude/*` (local tool settings)

### Naming quality
- Core module names are consistent and meaningful.
- `config.yaml.template` is clear and should remain in the root.
- Runtime-generated files have clear purpose (`poll_cache`, logs).
- Archived files are now separated in `archive/` to keep root clean.

## 5. Configuration
Primary file: `config.yaml`

Important sections:
- `jump_host`: SSH tunnel parameters
- `devices`: OLT/MSAN inventory with access credentials
- `polling.interval_seconds`: polling interval (default: `300`)
- `web.host` / `web.port`: bind address and port
- `logging.*`: log level, file, rotation
- `demo_mode`: test mode without device SSH

Note:
- Credentials are currently stored in plaintext config. For production, use secret management.

## 6. Start/Stop
### 6.1 Manual
```bash
cd /opt/oltmon
python3 lab_dashboard.py --config config.yaml
```

### 6.2 systemd
Unit: `oltmon.service`

```bash
sudo cp /opt/oltmon/oltmon.service /etc/systemd/system/oltmon.service
sudo systemctl daemon-reload
sudo systemctl enable oltmon
sudo systemctl restart oltmon
sudo systemctl status oltmon
```

Logs:
```bash
journalctl -u oltmon -f
```

## 7. Polling and Trigger Behavior
- Cyclic polling every `polling.interval_seconds` (default 300s)
- Manual poll via API: `POST /api/poll` (UI button "Poll Now")
- Poll results are kept in memory and persisted to `poll_cache.json`

## 8. API Overview
- `GET /` web UI
- `GET /api/data` full snapshot (all devices)
- `GET /api/device/<device_id>` single-device detail
- `POST /api/poll` trigger immediate poll
- Provisioning endpoints exist but currently return `501 Not Implemented`

## 9. Monitoring and Health Checks
Recommended checks:
1. HTTP check `GET /api/data` (status 200)
2. Sanity check for `next_poll` and `devices[]`
3. Log scan for recurring SSH failures
4. Log growth/rotation check for `lab_dashboard.log`

Example:
```bash
curl -s http://127.0.0.1:8081/api/data | jq '.next_poll, (.devices|length)'
```

## 10. Troubleshooting
### 10.1 UI not stable
Check:
- `journalctl -u oltmon -f`
- Browser console for API errors
- `GET /api/data` response time and JSON structure

### 10.2 SSH polling fails
Check:
- Jump host reachability
- Device credentials
- `ssh_legacy_rsa` enabled for MA5603T
- Timeouts (`connect_timeout`, `command_timeout`)
- Service environment includes `SSH_AUTH_SOCK` if agent auth is used

### 10.3 No fresh data
Check:
- Collector logs (`Polling ...`, `Poll done ...`)
- `poll_cache.json` update timestamp
- Poll interval configuration

## 11. Backup/Recovery
Backup:
- `config.yaml`
- `oltmon.service`
- optionally `poll_cache.json` and log files

Recovery:
1. Restore files
2. Install dependencies
3. Restart service
4. Validate via `/api/data`

## 12. Update Procedure (Recommended)
1. Validate changes in staging (`py_compile`, API smoke test)
2. Restart service
3. Post-deploy checks (`/api/data`, logs, UI)
4. Rollback with last known-good version if needed

## 13. Known Limits
- Provisioning/deprovision/reset APIs are scaffolded but not implemented yet.
- Some deep device parameters remain firmware/model dependent.
