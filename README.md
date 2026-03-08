# OLT-MSAN-Monitor

Web-based monitoring dashboard for Huawei OLT/MSAN lab environments.

The project polls Huawei devices via SSH (directly or through a jump host), normalizes data, and serves:
- a browser UI (`/`)
- a JSON API (`/api/data`, `/api/device/<id>`, `/api/poll`)

## Features
- OLT views: chassis, ONTs, pending/autofind, optics, VLAN/service-port, alarms
- MSAN views: chassis, DSL lines, line quality, alarms
- Background polling with in-memory + file cache
- Manual poll trigger via UI/API
- Optional jump-host SSH with agent support

## Repository Layout
- `lab_dashboard.py` main orchestration, parsers, embedded HTML
- `part1_ui.py` Flask routes/API wiring
- `part2_olt.py` OLT collection flow
- `part3_msan.py` MSAN collection flow
- `config.yaml.template` sanitized configuration template
- `docs/` operations and user documentation
- `live_samples/` CLI output samples for parser troubleshooting
- `oltmon.service` systemd unit source file

## Quick Start
1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Create runtime config:
   ```bash
   cp config.yaml.template config.yaml
   ```
3. Edit `config.yaml` for your environment (hosts, credentials, polling, thresholds).
4. Run:
   ```bash
   python3 lab_dashboard.py --config config.yaml
   ```
5. Open:
   ```text
   http://<server-ip>:8081
   ```

## systemd Deployment
```bash
sudo cp /opt/oltmon/oltmon.service /etc/systemd/system/oltmon.service
sudo systemctl daemon-reload
sudo systemctl enable --now oltmon
sudo systemctl status oltmon
```

## Security and Secrets
- Do not commit `config.yaml` (contains environment-specific credentials).
- Use `config.yaml.template` as the shareable baseline.
- Runtime artifacts (`poll_cache.json`, logs, cache folders) are excluded via `.gitignore`.

## API Endpoints
- `GET /` web UI
- `GET /api/data` full dataset
- `GET /api/device/<device_id>` single device data
- `POST /api/poll` trigger immediate polling

## Notes
- Provisioning/deprovision/reset endpoints are scaffolded but not implemented yet.
- Some deep metrics depend on firmware/model-specific CLI behavior.
