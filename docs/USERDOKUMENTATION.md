# User Documentation

## 1. Goal
This guide explains how to use the OLT/MSAN dashboard for operations and analysis.

## 2. Access
Open the web UI in a browser:
```text
http://<server-ip>:8081
```

File note:
- End users only need the running web UI.
- Runtime configuration is read from `config.yaml`; use `config.yaml.template` as the setup template.
- Files like `archive/*`, `lab_dashboard.log*`, `poll_cache.json`, and `__pycache__/` are technical artifacts.

## 3. UI Overview
- Header: live status, clock, "Poll Now" button
- Tabs: `Overview` + one tab per device
- Device subtabs:
  - OLT: `Chassis`, `ONTs`, `Pending`, `Optics`, `VLANs`, `Alarms`
  - MSAN: `Chassis`, `DSL Lines`, `Line Quality`, `Alarms`

## 4. Data Collection
- Automatic: every 5 minutes (300 seconds)
- Manual: click `Poll Now`

Note:
- After manual polling, values may need a few seconds to refresh.

## 5. Using the Overview Page
The overview provides:
- Total counts (for example online/offline devices and alarms)
- Device cards (status and core metrics)
- Short per-device summaries

Use it for:
- Fast incident triage
- Entry point into detailed device tabs

## 6. OLT Views
### 6.1 Chassis
- Slot occupancy and board types
- ONT density per slot/port (dot indicators)

### 6.2 ONTs
- ONT list with SN, vendor, model, FSP, status, Rx/Tx, distance, uptime
- Filter field for quick search

### 6.3 Pending
- Unprovisioned ONTs (autofind)

### 6.4 Optics
- Optical levels with emphasis on critical links

### 6.5 VLANs
- Service ports and VLAN mapping per ONT

### 6.6 Alarms
- Active OLT alarms with severity

## 7. MSAN Views
### 7.1 Chassis
- Board/slot state and per-slot port totals

### 7.2 DSL Lines
- Port status (`Activated`, `Deactivated`, `Retrain`, `Idle`)
- Profile/rate/SNR values per port
- Status filter in subtab header

### 7.3 Line Quality
- Quality-focused list for problematic lines (SNR/CRC and PM counters)

### 7.4 Alarms
- Active MSAN alarms with severity

## 8. Search and Filters
- Global search in overview for CPE/port related items
- Tab-specific filters in OLT/MSAN detail views

## 9. Quick Status Interpretation
- `online` / `activated`: normal operation
- `offline` / `deactivated`: currently inactive
- `retrain` / `training`: line resynchronization in progress
- High alarm count or poor SNR/optics: investigate further

## 10. Recommended Workflow
1. Check overview for global state
2. Open affected device tab
3. Select subtab matching issue type (alarms, optics, lines)
4. Trigger `Poll Now` when fresh data is required
5. Compare values and proceed with troubleshooting/escalation

## 11. FAQ
### Why do values not change immediately?
- Polling is cyclic (5 min). Use `Poll Now` for immediate refresh.

### Why are some fields empty (`—`)?
- The device did not provide that value, or port/ONT is not active.

### Why is a device shown as error/pending?
- Polling did not complete successfully (for example SSH timeout/authentication).

## 12. Current Limits
- Provisioning/deprovisioning actions are visible in the UI but still disabled.
- Write operations are planned for a later phase.
