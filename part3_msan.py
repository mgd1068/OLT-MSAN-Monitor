"""Part 3: MSAN data collection (MA5603T/MA5600T)."""

from typing import Any, Dict, List


def _safe_parse(parser_fn: Any, raw: str) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        return parser_fn(raw)
    except Exception:
        return {}


def _safe_call(fn: Any, log: Any, what: str) -> str:
    try:
        return fn()
    except Exception as exc:
        log.debug(f"MSAN optional command failed ({what}): {exc}")
        return ""


def collect_msan_data(cmds: Any, parser: Any, log: Any) -> Dict[str, Any]:
    """Collect and normalize MSAN data using provided command+parser classes."""
    boards = parser.parse_boards(cmds.get_boards())
    ports: List[Dict[str, Any]] = []

    for board in [b for b in boards if b.get("type") in ("vdsl", "adsl")]:
        slot = board["slot"]
        try:
            slot_ports = parser.parse_port_state(cmds.get_port_state(slot), slot)
            for p in slot_ports:
                p["board_type"] = board["type"]
                if p.get("status") in ("activated", "activating", "showtime", "retrain", "training"):
                    try:
                        p.update(parser.parse_line_data(cmds.get_line_data(slot, p["port"]), slot, p["port"]))
                    except Exception:
                        # Per-port line details may intermittently fail without breaking slot summary.
                        pass
                    # PM counters are expensive on MA5603T (diagnose mode). Poll only for
                    # stable active lines to keep cycle times predictable.
                    if p.get("status") in ("activated", "showtime"):
                        pm_raw = _safe_call(
                            lambda: cmds.get_line_performance(slot, p["port"]),
                            log,
                            f"line_performance {slot}/{p['port']}",
                        )
                        p.update(_safe_parse(parser.parse_line_performance, pm_raw))
            ports.extend(slot_ports)
        except Exception as exc:
            log.warning(f"MSAN slot {slot}: {exc}")

    alarms = parser.parse_alarms(cmds.get_alarms())
    uplinks = parser.parse_uplinks(_safe_call(cmds.get_uplinks, log, "uplinks"))
    system = parser.parse_device_health(_safe_call(cmds.get_device_health, log, "device_health"))
    profile_bound = sum(1 for p in ports if p.get("spec_prof") or p.get("ddr_prof") or p.get("udr_prof"))
    pm_bad = sum(1 for p in ports if int(p.get("ses_15m", 0) or 0) > 0 or int(p.get("uas_15m", 0) or 0) > 0)
    return {
        "boards": boards,
        "ports": ports,
        "alarms": alarms,
        "uplinks": uplinks,
        "system": system,
        "config_snapshot": {
            "ports_with_profile_binding": profile_bound,
            "ports_total": len(ports),
        },
        "stats": {
            "total_ports": len(ports),
            "activated_ports": sum(1 for p in ports if p.get("status") == "activated"),
            "deactivated_ports": sum(1 for p in ports if p.get("status") == "deactivated"),
            "retrain_ports": sum(1 for p in ports if p.get("status") == "retrain"),
            "idle_ports": sum(1 for p in ports if p.get("status") == "idle"),
            "active_alarms": len(alarms),
            "profile_bound_ports": profile_bound,
            "pm_problem_ports": pm_bad,
        },
    }
