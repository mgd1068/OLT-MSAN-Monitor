"""Part 1: Web UI/API for data display and manual poll triggering."""

from datetime import datetime, timezone
from typing import Any

from flask import Flask, Response, jsonify


def create_ui_app(cfg: Any, collector: Any, html_template: str) -> Flask:
    """Create the Flask UI app with read APIs + poll trigger."""
    app = Flask(__name__)

    @app.route("/")
    def index():
        resp = Response(html_template, mimetype="text/html")
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        resp.headers["Pragma"] = "no-cache"
        return resp

    @app.route("/api/data")
    def api_data():
        def _iso_utc(dt: datetime) -> str:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

        raw = collector.get_data()
        now = datetime.now(timezone.utc)

        devs = []
        for dev_cfg in cfg.devices:
            did = dev_cfg["id"]
            devs.append(raw.get(did, {
                "id": did,
                "name": dev_cfg.get("name", did),
                "type": dev_cfg["type"],
                "model": dev_cfg.get("model", ""),
                "host": dev_cfg.get("host", ""),
                "location": dev_cfg.get("location", ""),
                "status": "pending",
                "last_poll": None,
                "error": None,
                "data": {},
            }))

        for d in devs:
            if d.get("last_poll"):
                try:
                    d["last_poll"] = _iso_utc(datetime.fromisoformat(str(d["last_poll"]).replace("Z", "+00:00")))
                except Exception:
                    pass

        return jsonify({
            "timestamp": _iso_utc(now),
            "next_poll": _iso_utc(collector.next_poll),
            "polling_interval": cfg.polling_interval,
            "demo_mode": cfg.demo_mode,
            "thresholds": cfg.thresholds,
            "devices": devs,
        })

    @app.route("/api/device/<device_id>")
    def api_device(device_id: str):
        raw = collector.get_data()
        if device_id not in raw:
            return jsonify({"error": "Device not found"}), 404
        return jsonify(raw[device_id])

    @app.route("/api/poll", methods=["POST"])
    def api_poll():
        collector.poll_now()
        return jsonify({"status": "poll triggered"})

    @app.route("/api/device/<device_id>/provision", methods=["POST"])
    def api_provision(device_id: str):
        return jsonify({"error": "Not yet implemented — Phase 2"}), 501

    @app.route("/api/device/<device_id>/deprovision", methods=["POST"])
    def api_deprovision(device_id: str):
        return jsonify({"error": "Not yet implemented — Phase 2"}), 501

    @app.route("/api/device/<device_id>/reset-port", methods=["POST"])
    def api_reset_port(device_id: str):
        return jsonify({"error": "Not yet implemented — Phase 2"}), 501

    return app
