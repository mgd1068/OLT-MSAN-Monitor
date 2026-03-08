"""Part 2: OLT data collection (MA5800)."""

from typing import Any, Dict, List


def _safe_call(fn: Any, log: Any, what: str) -> str:
    try:
        return fn()
    except Exception as exc:
        log.debug(f"OLT optional command failed ({what}): {exc}")
        return ""


def collect_olt_data(cmds: Any, parser: Any, log: Any) -> Dict[str, Any]:
    """Collect and normalize OLT data using provided command+parser classes."""
    boards = parser.parse_boards(cmds.get_boards())
    all_onts: List[Dict[str, Any]] = []

    for board in [b for b in boards if b.get("type") in ("gpon", "xgspon")]:
        slot = board["slot"]
        try:
            onts = parser.parse_onts(cmds.get_onts(slot))
            for port in {o["port"] for o in onts}:
                try:
                    opt = parser.parse_optical(cmds.get_optical_info(slot, port), slot, port)
                    opt_map = {o["ont_id"]: o for o in opt}
                    for o in onts:
                        if o["port"] == port and o["ont_id"] in opt_map:
                            o["rx_power"] = opt_map[o["ont_id"]]["rx_power"]
                            o["tx_power"] = opt_map[o["ont_id"]]["tx_power"]
                except Exception:
                    # Do not fail full slot if optical details are temporarily unavailable.
                    pass
            all_onts.extend(onts)
        except Exception as exc:
            log.warning(f"OLT slot {slot}: {exc}")

    # Best-effort deep ONT details (state/config/firmware/auth).
    deep_targets = [o for o in all_onts if o.get("status") == "online"][:256]
    for o in deep_targets:
        try:
            raw = cmds.get_ont_detail(o["slot"], o["port"], o["ont_id"])
            detail = parser.parse_ont_detail(raw)
            if detail:
                o.update({k: v for k, v in detail.items() if v not in ("", None)})
        except Exception:
            # Keep collector robust even if command format differs on device release.
            pass

    autofind = parser.parse_autofind(cmds.get_autofind())
    service_ports = parser.parse_service_ports(cmds.get_service_ports())
    alarms = parser.parse_alarms(cmds.get_alarms())
    uplinks = parser.parse_uplinks(_safe_call(cmds.get_uplinks, log, "uplinks"))
    system = parser.parse_device_health(_safe_call(cmds.get_device_health, log, "device_health"))
    online = sum(1 for o in all_onts if o.get("status") == "online")
    profile_bound = sum(1 for o in all_onts if o.get("line_profile") or o.get("service_profile"))
    mismatch = sum(1 for o in all_onts if str(o.get("match_state", "")).lower() not in ("", "match", "normal"))

    return {
        "boards": boards,
        "onts": all_onts,
        "autofind": autofind,
        "service_ports": service_ports,
        "alarms": alarms,
        "uplinks": uplinks,
        "system": system,
        "config_snapshot": {
            "onts_with_profile_binding": profile_bound,
            "onts_total": len(all_onts),
            "service_ports_total": len(service_ports),
            "autofind_total": len(autofind),
        },
        "stats": {
            "total_onts": len(all_onts),
            "online_onts": online,
            "offline_onts": len(all_onts) - online,
            "pending_onts": len(autofind),
            "active_alarms": len(alarms),
            "profile_bound_onts": profile_bound,
            "profile_mismatch_onts": mismatch,
        },
    }
