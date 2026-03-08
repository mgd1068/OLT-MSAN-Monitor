#!/usr/bin/env python3
"""lab_dashboard.py — Huawei Lab Dashboard: OLT + MSAN Monitoring

Single-file web dashboard for Huawei MA5800 OLT and MA5603T MSAN devices.
Supports SSH via jump-host tunnel (dev) or direct connection (production).
Includes demo mode for frontend development without SSH access.

Architecture:
  ConfigLoader       — loads and validates config.yaml
  HuaweiSSHClient    — Paramiko SSH with jump-host + RSA-legacy support
  OLTCommands        — CLI command abstraction for MA5800 OLT
  MSANCommands       — CLI command abstraction for MA5603T MSAN
  OLTParser          — Parse MA5800 CLI text output
  MSANParser         — Parse MA5603T CLI text output
  DemoDataGenerator  — Realistic demo data without SSH
  DeviceCollector    — Background polling thread
  AuditLog           — Config-change log (Phase-2 prep)
  Flask app          — REST API + embedded HTML dashboard

Usage:
  python lab_dashboard.py [--config config.yaml]

Runtime file usage (project root):
  required:
    - lab_dashboard.py
    - part1_ui.py
    - part2_olt.py
    - part3_msan.py
    - config.yaml
  generated:
    - poll_cache.json
    - lab_dashboard.log (and rotated *.log.1, ...)
    - __pycache__/*
  optional/dev-only:
    - config.yaml.template
    - live_samples/*
    - docs/*
  not used at runtime:
    - *.bak_* backup files
    - CLAUDE_CODE_PROMPT.md

Version: 1.0.0
"""

import argparse
import json
import logging
import logging.handlers
import math
import random
import re
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import paramiko
import yaml
from flask import Flask, Response, jsonify
from part1_ui import create_ui_app
from part2_olt import collect_olt_data
from part3_msan import collect_msan_data

VERSION = "1.0.0"
DEFAULT_CONFIG_FILE = "config.yaml"

# Board name → logical type mapping
OLT_BOARD_TYPES: Dict[str, str] = {
    # Control / Main Processing Boards
    "H901SCUH": "control", "H831SCUB": "control", "H901CMUB": "control",
    "H902MPLB": "control", "H901MPLB": "control", "H902MPLA": "control",
    # GPON Boards
    "H901GPHF": "gpon", "H801GPHF": "gpon", "H902GPHF": "gpon",
    "H905GPHF": "gpon", "H901GPBH": "gpon", "H902GPBH": "gpon",
    "H905FLHF": "gpon", "H902CSHF": "gpon", "H905CSHF": "gpon",
    # XGS-PON / Combo Boards
    "H901XGSF": "xgspon", "H902XGSF": "xgspon", "H801XGSF": "xgspon",
    "H901EGSHF": "xgspon",
    # Uplink Boards
    "H802GPUF":  "uplink", "H901SFUND": "uplink", "H902PILA": "uplink",
    "H901PILA":  "uplink", "H802PILA":  "uplink",
    # Power Boards
    "H901PWEB": "power",   "H801PWEB": "power",
}

MSAN_BOARD_TYPES: Dict[str, str] = {
    # Control Boards
    "H805SCUB": "control", "H801SCUB": "control", "H801SCUK": "control",
    "H802SCUB": "control", "H80ASCUB": "control",
    # VDSL2 Boards
    "H835VDPE": "vdsl", "H836VDPE": "vdsl", "H831VDLE": "vdsl",
    "H80DVCPM": "vdsl", "H80DSDPM": "vdsl", "H806VPEC": "vdsl",
    "H80BVDPE": "vdsl",
    # ADSL2+ Boards
    "H831ADPE": "adsl", "H832ADPE": "adsl", "H831ADLE": "adsl",
    # GPON Boards (some MSANs have GPON uplink cards)
    "H807GPBH": "gpon", "H802GPBH": "gpon",
    # Uplink Boards
    "H902EPUF": "uplink", "H801EPUF": "uplink", "H802GICK": "uplink",
    "H801GICK": "uplink",
    # Power Boards
    "H801PWEB": "power", "H801PWDB": "power",
}


# ==============================================================================
# SECTION: CONFIGURATION
# ==============================================================================

class ConfigLoader:
    """Loads and validates config.yaml, provides typed accessors with defaults."""

    def __init__(self, path: str = DEFAULT_CONFIG_FILE):
        self.path = path
        self._raw: Dict[str, Any] = {}
        self.load()

    def load(self) -> None:
        """(Re)load config from disk."""
        with open(self.path, "r") as f:
            self._raw = yaml.safe_load(f) or {}

    def get(self, *keys, default=None):
        """Nested key access: cfg.get('web', 'port', default=8081)."""
        obj = self._raw
        for k in keys:
            if not isinstance(obj, dict):
                return default
            obj = obj.get(k)
            if obj is None:
                return default
        return obj

    @property
    def demo_mode(self) -> bool:
        return bool(self._raw.get("demo_mode", True))

    @property
    def devices(self) -> List[Dict]:
        return self._raw.get("devices", [])

    @property
    def jump_host(self) -> Dict:
        return self._raw.get("jump_host", {})

    @property
    def polling_interval(self) -> int:
        return int(self.get("polling", "interval_seconds") or 300)

    @property
    def web_host(self) -> str:
        return str(self.get("web", "host") or "0.0.0.0")

    @property
    def web_port(self) -> int:
        return int(self.get("web", "port") or 8081)

    @property
    def thresholds(self) -> Dict:
        return self._raw.get("thresholds", {})

    @property
    def demo_config(self) -> Dict:
        return self._raw.get("demo", {})


# ==============================================================================
# SECTION: SSH CLIENT
# ==============================================================================

class HuaweiSSHClient:
    """
    Interactive SSH shell session to a Huawei OLT or MSAN device.

    Handles Huawei CLI quirks:
    - Disables paging with 'scroll 512' on connect
    - Detects '---- More ----' and sends space to continue
    - Strips command echo and prompt lines from output
    - Supports jump-host tunneling via Paramiko channel

    For MSAN (MA5603T) with ssh_legacy_rsa=True the connection explicitly
    enables ssh-rsa host keys and DH-group14/group1 key exchange, because
    older Huawei firmware does not support modern algorithms and Paramiko >= 2.9
    disables ssh-rsa by default.
    """

    # Prompt detection must remain permissive across OLT/MSAN firmware variants.
    # Add '%' for diagnose prompts (e.g. "MA5603T(diagnose)%%").
    PROMPT_RE        = re.compile(r'[>#%)]\s*$', re.MULTILINE)
    MORE_RE          = re.compile(r'---- More ----', re.IGNORECASE)
    # Huawei interactive sub-prompt: "{ <cr>|keyword<K> }: "
    SUBPMT_RE        = re.compile(r'\{[^}]+\}\s*:\s*$')
    # Partial sub-prompt: opening brace without closing — device is waiting
    # for Enter before sending the rest.  Detected after ≥1.5 s of silence.
    PARTIAL_SUBPMT_RE = re.compile(r'\{[^}]*$')
    # Logout confirmation: "Are you sure to log out? (y/n)[n]:"
    LOGOUT_CONF_RE   = re.compile(r'\(y/n\)\[.\]\s*:\s*$', re.IGNORECASE)

    def __init__(self, device_cfg: Dict, jump_cfg: Optional[Dict] = None):
        self.device_cfg  = device_cfg
        self.jump_cfg    = jump_cfg
        self.host        = device_cfg["host"]
        self.port        = int(device_cfg.get("port", 22))
        self.username    = device_cfg["username"]
        self.password    = device_cfg["password"]
        self.timeout     = int(device_cfg.get("connect_timeout", 30))
        self.cmd_timeout = int(device_cfg.get("command_timeout", 30))
        self.legacy_rsa  = bool(device_cfg.get("ssh_legacy_rsa", False))

        self._jump_client:   Optional[paramiko.SSHClient] = None
        self._device_client: Optional[paramiko.SSHClient] = None
        self._shell:         Optional[paramiko.Channel]   = None

    def connect(self) -> None:
        """Establish SSH connection and open interactive shell."""
        sock = None

        # ── Jump-host tunnel (development mode) ──────────────────────────────
        if self.jump_cfg and self.jump_cfg.get("enabled"):
            self._jump_client = paramiko.SSHClient()
            self._jump_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

            jkw: Dict[str, Any] = dict(
                hostname=self.jump_cfg["host"],
                port=int(self.jump_cfg.get("port", 22)),
                timeout=int(self.jump_cfg.get("connect_timeout", 30)),
            )
            # Username is always required (even with SSH agent auth)
            jkw["username"] = self.jump_cfg["username"]
            if self.jump_cfg.get("use_agent", False):
                # Prefer agent auth, but allow key-file fallback for daemon/service
                # environments where no interactive SSH agent is available.
                jkw["allow_agent"] = True
                jkw["look_for_keys"] = bool(self.jump_cfg.get("look_for_keys", True))
                key_file = self.jump_cfg.get("identity_file")
                if key_file:
                    jkw["key_filename"] = str(key_file)
                key_pass = self.jump_cfg.get("identity_passphrase")
                if key_pass:
                    jkw["passphrase"] = str(key_pass)
            else:
                jkw["password"] = self.jump_cfg["password"]
                jkw["allow_agent"] = False
                jkw["look_for_keys"] = False

            self._jump_client.connect(**jkw)

            ka = int(self.jump_cfg.get("keepalive_interval", 60))
            if ka > 0:
                self._jump_client.get_transport().set_keepalive(ka)

            sock = self._jump_client.get_transport().open_channel(
                "direct-tcpip",
                (self.host, self.port),
                ("127.0.0.1", 0),
            )

        # ── Device connection ─────────────────────────────────────────────────
        if self.legacy_rsa:
            # MA5603T RSA workaround: re-enable ssh-rsa + legacy KEX.
            # Paramiko >= 2.9 disables ssh-rsa by default; older Huawei
            # firmware requires it.  We configure the Transport directly
            # before authentication so we can control security options.
            transport = paramiko.Transport(sock or (self.host, self.port))
            sec = transport.get_security_options()
            sec.kex = (
                "diffie-hellman-group14-sha256",
                "diffie-hellman-group14-sha1",
                "diffie-hellman-group1-sha1",
            )
            sec.key_types = ("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512")
            transport.connect(username=self.username, password=self.password)

            self._device_client = paramiko.SSHClient()
            self._device_client._transport = transport
        else:
            self._device_client = paramiko.SSHClient()
            self._device_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ckw: Dict[str, Any] = dict(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                look_for_keys=False,
                allow_agent=False,
                timeout=self.timeout,
            )
            if sock:
                ckw["sock"] = sock
            self._device_client.connect(**ckw)

        self._shell = self._device_client.invoke_shell(width=512, height=200)
        # Use a short recv() socket timeout so the deadline loop in
        # _read_until_prompt can react promptly.  The actual command
        # timeout is enforced by the deadline parameter, not this value.
        self._shell.settimeout(1)

        # Wait for initial prompt, disable pagination, then drain any
        # buffered delayed login messages (e.g. password-change warnings)
        # and enter configuration mode so all display/interface commands
        # are available.
        self._drain_login_banner(timeout=20)
        self.execute("scroll 512")
        self._drain_pending()
        self._enter_config_mode()

    def execute(self, command: str, timeout: Optional[int] = None) -> str:
        """
        Execute a CLI command and return cleaned output.

        Sends the command, waits for the prompt, handles pagination
        ('---- More ----'), and strips the command echo and prompt lines.

        Args:
            command: Huawei CLI command, e.g. 'display board 0'.
            timeout: Override default command timeout in seconds.

        Returns:
            Cleaned command output (echo and prompt removed).

        Raises:
            TimeoutError: If no prompt is detected within timeout.
        """
        if self._shell is None:
            raise RuntimeError("Not connected — call connect() first")

        self._drain_pending()
        self._shell.send(command + "\n")
        raw = self._read_until_prompt(timeout or self.cmd_timeout)

        lines = raw.splitlines()
        # Strip command echo (first line that contains the command)
        if lines and command.strip() in lines[0]:
            lines = lines[1:]
        # Strip trailing prompt line
        while lines and self.PROMPT_RE.search(lines[-1]):
            lines.pop()
        return "\n".join(lines)

    def _read_until_prompt(self, timeout: int = 30) -> str:
        """Accumulate shell output until a CLI prompt is detected.

        Uses short recv() intervals (shell.settimeout(1)) so the deadline is
        checked frequently, independent of the shell socket timeout.

        Handles Huawei-specific patterns:
        - '---- More ----' pagination: sends space to continue
        - '{ <cr>|...<K> }:' sub-prompts: sends Enter
        - '(y/n)[n]:' logout confirmation: sends 'n'
        - Partial sub-prompts (e.g. split '{ <cr>'): sends Enter after silence
        """
        buf = ""
        deadline = time.time() + timeout
        last_recv = time.time()
        while time.time() < deadline:
            try:
                chunk = self._shell.recv(65536).decode("utf-8", errors="replace")
                buf += chunk
                last_recv = time.time()
            except socket.timeout:
                # Check for a partial sub-prompt after ≥1.5 s of silence.
                # Some Huawei devices (MA5603T) send "{ <cr>" in one packet
                # and wait for Enter before completing the sub-prompt line.
                if (time.time() - last_recv) >= 1.5 and self.PARTIAL_SUBPMT_RE.search(buf):
                    self._shell.send("\n")
                    buf = ""
                    last_recv = time.time()

            if self.MORE_RE.search(buf):
                self._shell.send(" ")
                buf = buf[: buf.rfind("---- More ----")]
                continue

            if self.SUBPMT_RE.search(buf):
                self._shell.send("\n")
                buf = ""
                continue

            if self.LOGOUT_CONF_RE.search(buf):
                self._shell.send("n\n")
                buf = ""
                continue

            # Avoid a false-positive: the Huawei sub-prompt "{ <cr>||<K> }:"
            # contains ">" which matches PROMPT_RE.  Only treat ">" as a real
            # CLI prompt when there is no unclosed "{" block in the buffer.
            if self.PROMPT_RE.search(buf) and not self.PARTIAL_SUBPMT_RE.search(buf):
                return buf

        raise TimeoutError(f"No prompt from {self.host} within {timeout}s")

    def _drain_pending(self) -> None:
        """Discard any buffered/delayed data from the socket.

        Huawei devices sometimes send delayed messages (e.g. password-change
        warnings) that arrive after the initial banner.  Draining before each
        command prevents these from being mistaken for the previous command's
        response.
        """
        self._shell.settimeout(0.1)
        try:
            while True:
                try:
                    if not self._shell.recv(65536):
                        break
                except socket.timeout:
                    break
        finally:
            self._shell.settimeout(1)

    def _enter_config_mode(self) -> None:
        """Ensure the shell is in configuration mode (MA5800-X7(config)#).

        Huawei OLT/MSAN logins start in user view ('>').  Many display and
        all interface commands require configuration view.  This method:
          1. Checks the current prompt.
          2. If in user view, runs 'enable' to reach enabled view.
          3. If in enabled view, runs 'config' to reach configuration view.
          4. If already in configuration view, does nothing.
        Errors from 'enable'/'config' are silently ignored so the method is
        safe to call even if the device is already at the right level.
        """
        # Send blank line to determine current prompt
        self._drain_pending()
        self._shell.send("\n")
        try:
            buf = self._read_until_prompt(timeout=5)
        except TimeoutError:
            buf = ""

        if "(config" in buf:
            return  # already in config view

        if buf.rstrip().endswith("#"):
            # In enabled view — enter config
            try:
                self.execute("config")
            except Exception:
                pass
            return

        # In user view (>) — need enable then config
        try:
            self.execute("enable")
        except Exception:
            pass
        try:
            self.execute("config")
        except Exception:
            pass

    def _drain_login_banner(self, timeout: int = 20) -> None:
        """Wait for the initial CLI prompt after login.

        Huawei devices often send a multi-chunk login banner (copyright,
        last-login info, password warnings).  This method waits until no
        new data arrives for 0.5 s AND a prompt has been seen, ensuring
        all banner chunks are consumed before the first real command.
        """
        buf = ""
        deadline = time.time() + timeout
        last_recv = time.time()
        while time.time() < deadline:
            try:
                chunk = self._shell.recv(65536).decode("utf-8", errors="replace")
                buf += chunk
                last_recv = time.time()
            except socket.timeout:
                # 1 s of silence — if we've already seen a prompt, assume
                # the banner is complete.  Use 1.5 s to tolerate slow devices.
                if (self.PROMPT_RE.search(buf)
                        and not self.PARTIAL_SUBPMT_RE.search(buf)
                        and (time.time() - last_recv) > 1.5):
                    return
        if not self.PROMPT_RE.search(buf):
            raise TimeoutError(f"No initial prompt from {self.host} within {timeout}s")

    def close(self) -> None:
        """Close all SSH connections and channels."""
        for obj in (self._shell, self._device_client, self._jump_client):
            try:
                if obj:
                    obj.close()
            except Exception:
                pass
        self._shell = self._device_client = self._jump_client = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *_):
        self.close()


# ==============================================================================
# SECTION: COMMAND ABSTRACTION LAYER
# ==============================================================================

class OLTCommands:
    """
    CLI command abstraction for Huawei MA5800 OLT.

    Read commands (Phase 1 — implemented):
        get_boards, get_onts, get_optical_info, get_autofind, get_alarms

    Write commands (Phase 2 — NOT YET IMPLEMENTED):
        provision_ont, deprovision_ont, reset_ont_port
    """

    def __init__(self, client: HuaweiSSHClient):
        self.client = client

    def get_boards(self) -> str:
        return self.client.execute("display board 0")

    def get_onts(self, slot: int) -> str:
        # From config view: display ont info <frame> <slot> all
        # (no interface context needed for read-only display)
        return self.client.execute(f"display ont info 0 {slot} all")

    def get_optical_info(self, slot: int, port: int) -> str:
        # Optical info requires interface gpon context
        self.client.execute(f"interface gpon 0/{slot}")
        output = self.client.execute(f"display ont optical-info {port} all")
        self.client.execute("quit")
        return output

    def get_service_ports(self) -> str:
        return self.client.execute("display service-port all")

    def get_autofind(self) -> str:
        return self.client.execute("display ont autofind all")

    def get_alarms(self) -> str:
        return self.client.execute("display alarm active all")

    def get_ont_detail(self, slot: int, port: int, ont_id: int) -> str:
        # Detailed ONT state/config view (model/firmware/auth/profile vary by release).
        # Preferred syntax on MA5800 in GPON interface view:
        #   interface gpon 0/<slot>
        #   display ont info <port> <ont-id>
        # Fallback to a global syntax variant used on some releases.
        self.client.execute(f"interface gpon 0/{slot}")
        try:
            out = self.client.execute(f"display ont info {port} {ont_id}")
            low = out.lower()
            if "unknown command" in low or "% incomplete command" in low:
                out = self.client.execute(f"display ont info 0 {slot} {port} {ont_id}")
            return out
        finally:
            self.client.execute("quit")

    def get_uplinks(self) -> str:
        # Generic uplink/ethernet state table (format differs across MA5800 releases)
        return self.client.execute("display port state all")

    def get_device_health(self) -> str:
        # Try the most common system-health summary command.
        return self.client.execute("display cpu-mem")

    # ── Phase 2 stubs ────────────────────────────────────────────────────────

    def provision_ont(self, slot: int, port: int, sn: str,
                      line_profile: str, srv_profile: str) -> dict:
        """Provision a pending ONT. NOT YET IMPLEMENTED (Phase 2)."""
        raise NotImplementedError("Provisioning will be added in Phase 2")

    def deprovision_ont(self, slot: int, port: int, ont_id: int) -> dict:
        """Remove ONT from config. NOT YET IMPLEMENTED (Phase 2)."""
        raise NotImplementedError("Deprovisioning will be added in Phase 2")

    def reset_ont_port(self, slot: int, port: int, ont_id: int) -> dict:
        """Reset ONT port. NOT YET IMPLEMENTED (Phase 2)."""
        raise NotImplementedError("Port reset will be added in Phase 2")


class MSANCommands:
    """
    CLI command abstraction for Huawei MA5603T MSAN.

    Read commands (Phase 1 — implemented):
        get_boards, get_port_state, get_line_data, get_channel_info, get_alarms

    Write commands (Phase 2 — NOT YET IMPLEMENTED):
        activate_port, deactivate_port, reset_port
    """

    def __init__(self, client: HuaweiSSHClient):
        self.client = client

    @staticmethod
    def _cli_error(output: str) -> bool:
        low = (output or "").lower()
        return (
            "unknown command" in low
            or "% incomplete command" in low
            or "error locates at '^'" in low
            or "% parameter error" in low
            or "% too many parameters" in low
            or "failure:" in low
        )

    def get_boards(self) -> str:
        return self.client.execute("display board 0")

    def get_port_state(self, slot: int) -> str:
        return self.client.execute(f"display vdsl port state 0/{slot}")

    def get_line_data(self, slot: int, port: int) -> str:
        # MA5603T syntax differs by release. Prefer interface-vdsl context and
        # fall back to global forms used on some software builds.
        self.client.execute(f"interface vdsl 0/{slot}")
        try:
            out = ""
            for cmd in (
                f"display line operation {port}",
                f"display line operation-data {port}",
                f"display vdsl line-operation-data 0/{slot}/{port}",
                f"display vdsl line operation-data 0/{slot}/{port}",
            ):
                out = self.client.execute(cmd)
                if not self._cli_error(out):
                    return out
            return out
        finally:
            self.client.execute("quit")

    def get_channel_info(self, slot: int, port: int) -> str:
        return self.client.execute(f"display xdsl channel-info 0/{slot}/{port}")

    def get_alarms(self) -> str:
        return self.client.execute("display alarm active all")

    def get_uplinks(self) -> str:
        return self.client.execute("display port state all")

    def get_device_health(self) -> str:
        return self.client.execute("display cpu-mem")

    def get_line_performance(self, slot: int, port: int) -> str:
        # 15min PM counters on MA5603T are exposed in diagnose mode.
        try:
            self.client.execute("diagnose")
            out = ""
            for cmd in (
                f"display xdsl statistics performance 0/{slot}/{port} line-showtime co current-15minutes",
                f"display xdsl statistics performance 0/{slot}/{port} channel 1 co current-15minutes",
                f"display xdsl statistics performance 0/{slot}/{port} line-showtime cpe current-15minutes",
            ):
                out = self.client.execute(cmd)
                if not self._cli_error(out):
                    return out
            return out
        finally:
            try:
                # Leave diagnose mode and return to config mode for following commands.
                self.client.execute("quit")
                self.client.execute("config")
            except Exception:
                pass

    # ── Phase 2 stubs ────────────────────────────────────────────────────────

    def activate_port(self, slot: int, port: int) -> dict:
        """Activate xDSL port. NOT YET IMPLEMENTED (Phase 2)."""
        raise NotImplementedError("Port activation will be added in Phase 2")

    def deactivate_port(self, slot: int, port: int) -> dict:
        """Deactivate xDSL port. NOT YET IMPLEMENTED (Phase 2)."""
        raise NotImplementedError("Port deactivation will be added in Phase 2")


# ==============================================================================
# SECTION: PARSERS
# ==============================================================================

class OLTParser:
    """Parses Huawei MA5800 OLT CLI text output into structured Python dicts."""

    _BOARD_RE = re.compile(
        r'^\s*(\d+)\s+(\S+)\s+'
        r'(Normal|Active_normal|Standby_normal|Failed|Absent|Offline|Auto_find)',
        re.IGNORECASE,
    )
    _ONT_RE = re.compile(
        # F/ S/P (with optional spaces around slashes), ONT-ID, SN, control, run-state
        r'^\s*(\d+)/\s*(\d+)/\s*(\d+)\s+(\d+)\s+(\S{12,})\s+(\S+)\s+(\S+)',
    )
    _OPT_RE = re.compile(
        r'^\s*(\d+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)',
    )
    _SVCPORT_RE = re.compile(
        r'^\s*(\d+)\s+(\d+)\s+(\w+)\s+(\w+)\s+'   # idx vlan_id attr port_type
        r'(\d+)/\s*(\d+)\s*/\s*(\d+)\s+'           # frame/slot/port
        r'(\d+)\s+\d+\s+\S+\s+\S+\s+\d+\s+\d+\s+(\S+)',  # ont_id ... state
    )
    _AUTO_FSP_RE = re.compile(r'F/S/P\s*:\s*(\d+)/(\d+)/(\d+)')
    _AUTO_SN_RE  = re.compile(r'Ont SN\s*:\s*(\S+)')
    _AUTO_VENDOR_RE = re.compile(r'VendorID\s*:\s*(\S+)')
    _AUTO_MODEL_RE  = re.compile(r'Ont Version\s*:\s*(\S.*\S|\S)')
    _AUTO_TIME_RE   = re.compile(r'Ont autofind time\s*:\s*(\S.*\S|\S)')
    _ALARM_RE = re.compile(
        r'^\s*(\S.+?\S)\s{2,}(Critical|Major|Minor|Warning)\s+(\S+)',
        re.IGNORECASE,
    )
    _KV_RE = re.compile(r'^\s*([A-Za-z][A-Za-z0-9 _/()-]+?)\s*:\s*(.+?)\s*$')
    _UPLINK_RE = re.compile(
        r'^\s*(\d+/\d+/\d+)\s+(up|down|administratively down|admin down)\s+(\S+)?',
        re.IGNORECASE,
    )

    @classmethod
    def parse_boards(cls, output: str) -> List[Dict]:
        """Parse 'display board 0' — returns list of board dicts."""
        boards = []
        for line in output.splitlines():
            m = cls._BOARD_RE.match(line)
            if not m:
                continue
            slot   = int(m.group(1))
            name   = m.group(2).upper()
            status = m.group(3).lower()
            btype  = OLT_BOARD_TYPES.get(name, "unknown")
            boards.append({
                "slot":       slot,
                "name":       name,
                "status":     status,
                "type":       btype,
                "port_count": 8 if "GPHF" in name or "XGSF" in name or "EGSHF" in name else 2,
            })
        return boards

    @classmethod
    def parse_onts(cls, output: str) -> List[Dict]:
        """Parse 'display ont info 0 <slot>'."""
        onts = []
        for line in output.splitlines():
            m = cls._ONT_RE.match(line)
            if not m:
                continue
            frame, slot, port = int(m.group(1)), int(m.group(2)), int(m.group(3))
            sn = m.group(5)
            # Huawei ONT SN = 4-byte ASCII vendor + 4-byte hex serial
            try:
                vendor = bytes.fromhex(sn[:8]).decode("ascii").rstrip("\x00")
            except Exception:
                vendor = sn[:4]
            onts.append({
                "frame":      frame,
                "slot":       slot,
                "port":       port,
                "ont_id":     int(m.group(4)),
                "sn":         sn,
                "vendor":     vendor,
                "model":      "",
                "control":    m.group(6).lower(),
                "status":     m.group(7).lower(),
                "fsp":        f"{frame}/{slot}/{port}",
                "rx_power":   None,
                "tx_power":   None,
                "distance_m": None,
                "uptime_s":   None,
                "down_cause": "",
                "run_state": "",
                "config_state": "",
                "match_state": "",
                "auth_method": "",
                "line_profile": "",
                "service_profile": "",
                "firmware": "",
                "temperature_c": None,
                "voltage_v": None,
                "bias_current_ma": None,
            })
        return onts

    @classmethod
    def parse_optical(cls, output: str, slot: int, port: int) -> List[Dict]:
        """Parse 'display ont optical-info' output."""
        result = []
        for line in output.splitlines():
            m = cls._OPT_RE.match(line)
            if not m:
                continue
            result.append({
                "slot":     slot,
                "port":     port,
                "ont_id":   int(m.group(1)),
                "rx_power": float(m.group(2)),
                "tx_power": float(m.group(3)),
                "olt_rx":   float(m.group(4)),
            })
        return result

    @classmethod
    def parse_autofind(cls, output: str) -> List[Dict]:
        """Parse 'display ont autofind all' (multi-line block format)."""
        pending = []
        current: Dict = {}
        for line in output.splitlines():
            m = cls._AUTO_FSP_RE.search(line)
            if m:
                current["frame"] = int(m.group(1))
                current["slot"]  = int(m.group(2))
                current["port"]  = int(m.group(3))
                current["fsp"]   = f"{m.group(1)}/{m.group(2)}/{m.group(3)}"
                continue
            m = cls._AUTO_SN_RE.search(line)
            if m:
                current["sn"] = m.group(1)
                continue
            m = cls._AUTO_VENDOR_RE.search(line)
            if m:
                current["vendor"] = m.group(1)
                continue
            m = cls._AUTO_MODEL_RE.search(line)
            if m:
                current["model"] = m.group(1)
                continue
            m = cls._AUTO_TIME_RE.search(line)
            if m:
                current["found_at"] = m.group(1)
                # End of block — save if we have minimum fields
                if "sn" in current and "fsp" in current:
                    pending.append(current)
                current = {}
        return pending

    @classmethod
    def parse_service_ports(cls, output: str) -> List[Dict]:
        """Parse 'display service-port all' — VLAN/GEM port table."""
        result = []
        for line in output.splitlines():
            m = cls._SVCPORT_RE.match(line)
            if not m:
                continue
            frame, slot, port = int(m.group(5)), int(m.group(6)), int(m.group(7))
            result.append({
                "index":     int(m.group(1)),
                "vlan_id":   int(m.group(2)),
                "vlan_attr": m.group(3),
                "port_type": m.group(4),
                "frame":     frame,
                "slot":      slot,
                "port":      port,
                "ont_id":    int(m.group(8)),
                "state":     m.group(9).lower(),
                "fsp":       f"{frame}/{slot}/{port}",
            })
        return result

    @classmethod
    def parse_alarms(cls, output: str) -> List[Dict]:
        """Parse 'display alarm active all'."""
        alarms = []
        for line in output.splitlines():
            m = cls._ALARM_RE.match(line)
            if not m:
                continue
            alarms.append({
                "name":     m.group(1).strip(),
                "severity": m.group(2).lower(),
                "object":   m.group(3),
            })
        return alarms

    @classmethod
    def parse_ont_detail(cls, output: str) -> Dict[str, Any]:
        """
        Parse detailed ONT information block.
        Works best-effort across firmware variants.
        """
        d: Dict[str, Any] = {}
        kv: Dict[str, str] = {}
        for line in output.splitlines():
            m = cls._KV_RE.match(line)
            if m:
                kv[m.group(1).strip().lower()] = m.group(2).strip()

        # State/config keys (naming differs by software version)
        d["run_state"] = kv.get("run state", kv.get("run-state", ""))
        d["config_state"] = kv.get("config state", kv.get("config-state", ""))
        d["match_state"] = kv.get("match state", kv.get("match-state", ""))
        d["auth_method"] = kv.get("authenticate mode", kv.get("auth mode", ""))
        d["line_profile"] = kv.get("line profile id", kv.get("line profile", ""))
        d["service_profile"] = kv.get("service profile id", kv.get("service profile", ""))
        d["firmware"] = kv.get("software version", kv.get("ont software version", ""))
        d["down_cause"] = kv.get("last down cause", kv.get("down cause", ""))

        for key, out, conv in [
            ("temperature", "temperature_c", float),
            ("voltage", "voltage_v", float),
            ("bias current", "bias_current_ma", float),
            ("distance(m)", "distance_m", int),
        ]:
            for k, v in kv.items():
                if key in k:
                    m = re.search(r'[-+]?\d+(?:\.\d+)?', v)
                    if m:
                        try:
                            d[out] = conv(m.group(0))
                        except Exception:
                            pass
                    break
        return d

    @classmethod
    def parse_uplinks(cls, output: str) -> List[Dict[str, Any]]:
        uplinks: List[Dict[str, Any]] = []
        for line in output.splitlines():
            m = cls._UPLINK_RE.match(line)
            if not m:
                continue
            uplinks.append({
                "port": m.group(1),
                "oper_state": m.group(2).lower(),
                "speed": (m.group(3) or "").lower(),
            })
        return uplinks

    @classmethod
    def parse_device_health(cls, output: str) -> Dict[str, Any]:
        """
        Parse CPU/MEM/TEMP indicators from generic health output.
        """
        health: Dict[str, Any] = {}
        patterns = {
            "cpu_percent": r'cpu[^0-9]*([0-9]+(?:\.[0-9]+)?)\s*%',
            "mem_percent": r'(?:mem|memory)[^0-9]*([0-9]+(?:\.[0-9]+)?)\s*%',
            "temperature_c": r'temp(?:erature)?[^0-9-]*([-+]?[0-9]+(?:\.[0-9]+)?)\s*(?:c|°c)?',
        }
        low = output.lower()
        for key, pat in patterns.items():
            m = re.search(pat, low, re.IGNORECASE)
            if m:
                try:
                    health[key] = float(m.group(1))
                except Exception:
                    pass
        return health


class MSANParser:
    """Parses Huawei MA5603T MSAN CLI text output into structured Python dicts."""

    _BOARD_RE = re.compile(
        r'^\s*(\d+)\s+(\S+)\s+'
        r'(Normal|Active_normal|Standby_normal|Failed|Absent|Auto_find)',
        re.IGNORECASE,
    )
    _PORT_RE = re.compile(
        r'^\s*(\d+)\s+(Activated|Activating|Deactivated|Idle|Training|Retrain|LOS|LOF|Showtime)\s+(\S+)'
        r'(?:\s+(\d+)\s+(\d+)\s+(\d+))?',   # alarm_prof  spec_prof  upbo_prof (optional)
        re.IGNORECASE,
    )
    _CHAN_RE = re.compile(
        r'^\s*(\d+)\.(\d+)\s+(\d+)\s+(\d+)\s+(\d+)',  # port.ch  ddr_prof  udr_prof  inp_prof
    )
    _LINE_KEY_RE = re.compile(
        r'^\s*(DS|US)\s+(Actual|Attainable)\s+Rate\s*:\s*([\d.]+)',
        re.IGNORECASE,
    )
    _LINE_RATE2_RE = re.compile(
        r'^\s*(Actual line rate|Maximum attainable rate)\s+'
        r'(downstream|upstream)\(kbps\)\s*:\s*([\d.]+)',
        re.IGNORECASE,
    )
    _SNR_RE  = re.compile(r'^\s*(DS|US)\s+SNR\s+Margin\s*:\s*([\d.]+)', re.IGNORECASE)
    _SNR2_RE = re.compile(r'^\s*Line SNR margin\s+(downstream|upstream)\(dB\)\s*:\s*([\d.]+)', re.IGNORECASE)
    _ATT_RE  = re.compile(r'^\s*(DS|US)\s+Attenuation\s*:\s*([\d.]+)', re.IGNORECASE)
    _ATT2_RE = re.compile(
        r'^\s*(?:Signal|Line) attenuation\s+(downstream|upstream)\(dB\)\s*:\s*([\d.]+)',
        re.IGNORECASE,
    )
    _CRC_RE  = re.compile(r'^\s*(DS|US)\s+CRC\s+(?:Count|Errors)\s*:\s*(\d+)', re.IGNORECASE)
    _FEC_RE  = re.compile(r'^\s*(DS|US)\s+FEC\s*:\s*(\d+)', re.IGNORECASE)
    _PROF_RE = re.compile(r'Line\s+Profile\s*:\s*(\S+)', re.IGNORECASE)
    _PROF2_RE = re.compile(r'Current\s+VDSL2\s+profile\s*:\s*(\S+)', re.IGNORECASE)
    _VEND_RE = re.compile(r'CPE\s+Vendor\s*:\s*(.+)', re.IGNORECASE)
    _ALARM_RE = re.compile(
        r'^\s*(\S.+?\S)\s{2,}(Critical|Major|Minor|Warning)\s+(\S+)',
        re.IGNORECASE,
    )
    _PM_RE = re.compile(r'^\s*(ES|SES|UAS|LOS|LOF|CRC|FEC)\s*(?:Count|Errors)?\s*:\s*(\d+)', re.IGNORECASE)
    _STATE_KV_RE = re.compile(r'^\s*(Vectoring|SRA|Bitswap|Interleave|INP|Delay)\s*:\s*(\S.*\S|\S)', re.IGNORECASE)
    _UPLINK_RE = re.compile(
        r'^\s*(\d+/\d+/\d+)\s+(up|down|administratively down|admin down)\s+(\S+)?',
        re.IGNORECASE,
    )

    @classmethod
    def parse_boards(cls, output: str) -> List[Dict]:
        boards = []
        for line in output.splitlines():
            m = cls._BOARD_RE.match(line)
            if not m:
                continue
            slot  = int(m.group(1))
            name  = m.group(2).upper()
            btype = MSAN_BOARD_TYPES.get(name, "unknown")
            pc = 48 if "VDPE" in name or "ADPE" in name else (24 if "VDLE" in name or "ADLE" in name else 2)
            boards.append({
                "slot": slot, "name": name, "status": m.group(3).lower(),
                "type": btype, "port_count": pc,
            })
        return boards

    @classmethod
    def parse_port_state(cls, output: str, slot: int = 0) -> List[Dict]:
        port_map: Dict[int, Dict] = {}
        for line in output.splitlines():
            # Port status + profile row
            m = cls._PORT_RE.match(line)
            if m:
                pn = int(m.group(1))
                port_map[pn] = {
                    "slot":       slot,
                    "port":       pn,
                    "status":     m.group(2).lower(),
                    "loopback":   m.group(3),
                    "fsp":        f"0/{slot}/{pn}",
                    "alarm_prof": int(m.group(4)) if m.group(4) else None,
                    "spec_prof":  int(m.group(5)) if m.group(5) else None,
                    "upbo_prof":  int(m.group(6)) if m.group(6) else None,
                }
                continue
            # Channel info row: port.channel  ddr_prof  udr_prof  inp_prof
            m = cls._CHAN_RE.match(line)
            if m:
                pn = int(m.group(1))
                if pn in port_map:
                    port_map[pn]["ddr_prof"] = int(m.group(3))
                    port_map[pn]["udr_prof"] = int(m.group(4))
                    port_map[pn]["inp_prof"] = int(m.group(5))
        return list(port_map.values())

    @classmethod
    def parse_line_data(cls, output: str, slot: int, port: int) -> Dict:
        d: Dict[str, Any] = {"slot": slot, "port": port}
        for line in output.splitlines():
            m = cls._LINE_KEY_RE.match(line)
            if m:
                key = f"{m.group(1).lower()}_{m.group(2).lower()}_rate"
                d[key] = float(m.group(3))
                continue
            m = cls._LINE_RATE2_RE.match(line)
            if m:
                direction = "ds" if m.group(2).lower().startswith("down") else "us"
                metric = "actual_rate" if "actual" in m.group(1).lower() else "attainable_rate"
                d[f"{direction}_{metric}"] = float(m.group(3))
                continue
            for pat, tmpl in [(cls._SNR_RE, "{}_snr"), (cls._ATT_RE, "{}_attenuation")]:
                m = pat.match(line)
                if m:
                    d[tmpl.format(m.group(1).lower())] = float(m.group(2))
                    break
            m = cls._SNR2_RE.match(line)
            if m:
                direction = "ds" if m.group(1).lower().startswith("down") else "us"
                d[f"{direction}_snr"] = float(m.group(2))
                continue
            m = cls._ATT2_RE.match(line)
            if m:
                direction = "ds" if m.group(1).lower().startswith("down") else "us"
                # Prefer line attenuation; if not present keep first value (signal attenuation).
                key = f"{direction}_attenuation"
                if key not in d or line.lower().strip().startswith("line attenuation"):
                    d[key] = float(m.group(2))
                continue
            for pat, tmpl in [(cls._CRC_RE, "{}_crc"), (cls._FEC_RE, "{}_fec")]:
                m = pat.match(line)
                if m:
                    d[tmpl.format(m.group(1).lower())] = int(m.group(2))
                    break
            m = cls._PROF_RE.search(line)
            if m:
                d["profile"] = m.group(1)
            m = cls._PROF2_RE.search(line)
            if m:
                d["profile"] = m.group(1)
            m = cls._VEND_RE.search(line)
            if m:
                d["cpe_vendor"] = m.group(1).strip()
            m = cls._STATE_KV_RE.match(line)
            if m:
                key = m.group(1).strip().lower().replace(" ", "_")
                d[key] = m.group(2).strip().lower()
            m = re.search(r'Firmware\s*Version\s*:\s*(\S.*\S|\S)', line, re.IGNORECASE)
            if m:
                d["cpe_firmware"] = m.group(1).strip()
        return d

    @classmethod
    def parse_alarms(cls, output: str) -> List[Dict]:
        alarms = []
        for line in output.splitlines():
            m = cls._ALARM_RE.match(line)
            if not m:
                continue
            alarms.append({
                "name": m.group(1).strip(),
                "severity": m.group(2).lower(),
                "object": m.group(3),
            })
        return alarms

    @classmethod
    def parse_line_performance(cls, output: str) -> Dict[str, Any]:
        d: Dict[str, Any] = {}
        for line in output.splitlines():
            m = cls._PM_RE.match(line)
            if m:
                d[m.group(1).lower()] = int(m.group(2))
                continue
            # MA5603T diagnose output (current-15minutes):
            # "Count of errored seconds : 0"
            m = re.search(r'Count of errored seconds\s*:\s*(\d+)', line, re.IGNORECASE)
            if m:
                d["es_15m"] = int(m.group(1))
                continue
            m = re.search(r'Count of severely errored seconds\s*:\s*(\d+)', line, re.IGNORECASE)
            if m:
                d["ses_15m"] = int(m.group(1))
                continue
            m = re.search(r'Count of unavailable seconds\s*:\s*(\d+)', line, re.IGNORECASE)
            if m:
                d["uas_15m"] = int(m.group(1))
                continue
            m = re.search(r'Count of loss of signal seconds\s*:\s*(\d+)', line, re.IGNORECASE)
            if m:
                d["los_15m"] = int(m.group(1))
                continue
            m = re.search(r'Count of loss of frame seconds\s*:\s*(\d+)', line, re.IGNORECASE)
            if m:
                d["lof_15m"] = int(m.group(1))
                continue
            m = re.search(r'Count of forward error correction seconds\s*:\s*(\d+)', line, re.IGNORECASE)
            if m:
                d["fec_15m"] = int(m.group(1))
                continue
            # rolling windows (15min/24h) if present
            m = re.search(r'15\s*min.*(ES|SES|UAS|CRC|FEC)\s*:\s*(\d+)', line, re.IGNORECASE)
            if m:
                d[f"{m.group(1).lower()}_15m"] = int(m.group(2))
            m = re.search(r'24\s*h.*(ES|SES|UAS|CRC|FEC)\s*:\s*(\d+)', line, re.IGNORECASE)
            if m:
                d[f"{m.group(1).lower()}_24h"] = int(m.group(2))
        return d

    @classmethod
    def parse_uplinks(cls, output: str) -> List[Dict[str, Any]]:
        uplinks: List[Dict[str, Any]] = []
        for line in output.splitlines():
            m = cls._UPLINK_RE.match(line)
            if not m:
                continue
            uplinks.append({
                "port": m.group(1),
                "oper_state": m.group(2).lower(),
                "speed": (m.group(3) or "").lower(),
            })
        return uplinks

    @classmethod
    def parse_device_health(cls, output: str) -> Dict[str, Any]:
        health: Dict[str, Any] = {}
        patterns = {
            "cpu_percent": r'cpu[^0-9]*([0-9]+(?:\.[0-9]+)?)\s*%',
            "mem_percent": r'(?:mem|memory)[^0-9]*([0-9]+(?:\.[0-9]+)?)\s*%',
            "temperature_c": r'temp(?:erature)?[^0-9-]*([-+]?[0-9]+(?:\.[0-9]+)?)\s*(?:c|°c)?',
        }
        low = output.lower()
        for key, pat in patterns.items():
            m = re.search(pat, low, re.IGNORECASE)
            if m:
                try:
                    health[key] = float(m.group(1))
                except Exception:
                    pass
        return health


# ==============================================================================
# SECTION: DEMO DATA GENERATOR
# ==============================================================================

class DemoDataGenerator:
    """
    Generates realistic Huawei OLT/MSAN demo data without SSH.

    Used when demo_mode=true in config.yaml.  The seeded RNG produces a
    consistent board/slot layout across restarts; the non-seeded RNG adds
    small value noise (optical levels, sync rates) each poll cycle.
    """

    ONT_VENDORS = ["HWTC", "ALCL", "ZTEG", "COMS", "SAXT"]
    ONT_MODELS: Dict[str, List[str]] = {
        "HWTC": ["HG8245H", "HG8247H", "EG8145V5", "HG8245Q"],
        "ALCL": ["G-240W-A", "G-010G-P", "I-240W-A"],
        "ZTEG": ["F680", "F660", "F601"],
        "COMS": ["CH7465LG", "TC7115"],
        "SAXT": ["RG-N18003", "RG-N18000"],
    }
    XDSL_VENDORS = ["BRCM", "IFTN", "IKNS", "BDCM", "MTLK"]
    OLT_ALARMS   = ["LOS", "LOSi", "Dying-Gasp", "Temperature-High",
                    "Power-Fail", "ONT-Offline", "GPON-Signal-Degraded"]
    MSAN_ALARMS  = ["xDSL-Line-Fail", "xDSL-CRC-Exceed", "xDSL-SNR-Margin-Low",
                    "Board-Offline", "Power-Fail", "xDSL-Training-Fail"]

    def __init__(self, cfg: ConfigLoader):
        self.cfg   = cfg
        self._rng  = random.Random(42)   # fixed seed → stable layout
        self._noise = random.Random()    # live noise each poll

    # ── OLT ───────────────────────────────────────────────────────────────────

    def generate_olt_data(self, device_cfg: Dict) -> Dict:
        """Generate a complete OLT dataset."""
        dcfg = self.cfg.demo_config
        n_onts   = int(dcfg.get("olt_ont_count", 150))
        n_pend   = int(dcfg.get("pending_count", 4))
        n_alarms = int(dcfg.get("alarm_count", 5))
        off_r    = float(dcfg.get("offline_ratio", 0.08))

        boards   = self._olt_boards()
        onts     = self._olt_onts(boards, n_onts, off_r)
        autofind = self._olt_autofind(boards, n_pend)
        alarms   = self._olt_alarms(n_alarms, onts)
        online   = sum(1 for o in onts if o["status"] == "online")

        return {
            "boards":   boards,
            "onts":     onts,
            "autofind": autofind,
            "alarms":   alarms,
            "uplinks": [
                {"port": "0/18/0", "oper_state": "up", "speed": "10ge"},
                {"port": "0/19/0", "oper_state": "up", "speed": "10ge"},
            ],
            "system": {
                "cpu_percent": round(self._noise.uniform(8, 36), 1),
                "mem_percent": round(self._noise.uniform(22, 58), 1),
                "temperature_c": round(self._noise.uniform(34, 49), 1),
            },
            "config_snapshot": {
                "onts_with_profile_binding": len(onts),
                "onts_total": len(onts),
                "service_ports_total": 0,
                "autofind_total": len(autofind),
            },
            "stats": {
                "total_onts":    len(onts),
                "online_onts":   online,
                "offline_onts":  len(onts) - online,
                "pending_onts":  len(autofind),
                "active_alarms": len(alarms),
            },
        }

    def _olt_boards(self) -> List[Dict]:
        layout = [
            (0,  "H831SCUB",  "active_normal",  "control",  0),
            (1,  "H831SCUB",  "standby_normal", "control",  0),
            (10, "H901GPHF",  "normal",          "gpon",     8),
            (11, "H901GPHF",  "normal",          "gpon",     8),
            (12, "H901GPHF",  "normal",          "gpon",     8),
            (13, "H901XGSF",  "normal",          "xgspon",   8),
            (18, "H802GPUF",  "normal",          "uplink",   2),
            (19, "H802GPUF",  "normal",          "uplink",   2),
            (20, "H901PWEB",  "normal",          "power",    0),
        ]
        return [
            {"slot": s, "name": n, "status": st, "type": t, "port_count": pc}
            for s, n, st, t, pc in layout
        ]

    def _olt_onts(self, boards: List[Dict], count: int, off_r: float) -> List[Dict]:
        svc = [b for b in boards if b["type"] in ("gpon", "xgspon")]
        onts: List[Dict] = []
        idx = 0
        per_board = math.ceil(count / max(len(svc), 1))

        for board in svc:
            slot = board["slot"]
            ports = board["port_count"]
            per_port = math.ceil(per_board / max(ports, 1))

            for port in range(ports):
                for pid in range(per_port):
                    if idx >= count:
                        break
                    vendor = self._rng.choice(self.ONT_VENDORS)
                    sn     = vendor + "".join(self._rng.choices("0123456789ABCDEF", k=8))
                    model  = self._rng.choice(self.ONT_MODELS.get(vendor, ["Unknown"]))
                    is_off = self._noise.random() < off_r

                    rx = round(self._noise.uniform(-26.5, -14.0), 2) if not is_off else None
                    tx = round(self._noise.uniform(1.5, 4.5), 2) if not is_off else None

                    onts.append({
                        "frame":      0,
                        "slot":       slot,
                        "port":       port,
                        "ont_id":     pid,
                        "sn":         sn,
                        "vendor":     vendor,
                        "model":      model,
                        "control":    "active",
                        "status":     "offline" if is_off else "online",
                        "fsp":        f"0/{slot}/{port}",
                        "rx_power":   rx,
                        "tx_power":   tx,
                        "distance_m": int(self._noise.uniform(100, 12000)),
                        "uptime_s":   0 if is_off else int(self._noise.uniform(3600, 5_000_000)),
                        "down_cause": self._rng.choice(["dying-gasp", "los", "power-off", ""]) if is_off else "",
                        "run_state": "online" if not is_off else "offline",
                        "config_state": "normal",
                        "match_state": "match",
                        "auth_method": "sn-auth",
                        "line_profile": "default-ftth",
                        "service_profile": "default-internet",
                        "firmware": self._rng.choice(["V3R019C10", "V5R021C00"]),
                        "temperature_c": round(self._noise.uniform(32, 52), 1) if not is_off else None,
                        "voltage_v": round(self._noise.uniform(3.1, 3.4), 2) if not is_off else None,
                        "bias_current_ma": round(self._noise.uniform(8, 16), 1) if not is_off else None,
                    })
                    idx += 1
                if idx >= count:
                    break
            if idx >= count:
                break
        return onts

    def _olt_autofind(self, boards: List[Dict], count: int) -> List[Dict]:
        svc = [b for b in boards if b["type"] in ("gpon", "xgspon")]
        result = []
        for _ in range(count):
            board  = self._rng.choice(svc)
            vendor = self._rng.choice(self.ONT_VENDORS)
            sn     = vendor + "".join(self._rng.choices("0123456789ABCDEF", k=8))
            port   = self._rng.randint(0, board["port_count"] - 1)
            result.append({
                "frame":  0,
                "slot":   board["slot"],
                "port":   port,
                "sn":     sn,
                "vendor": vendor,
                "model":  self._rng.choice(self.ONT_MODELS.get(vendor, ["Unknown"])),
                "fsp":    f"0/{board['slot']}/{port}",
            })
        return result

    def _olt_alarms(self, count: int, onts: List[Dict]) -> List[Dict]:
        offline = [o for o in onts if o["status"] == "offline"]
        alarms  = []
        for _ in range(count):
            name = self._rng.choice(self.OLT_ALARMS)
            sev  = self._rng.choice(["critical", "major", "major", "minor", "warning"])
            if offline and self._noise.random() > 0.3:
                o   = self._rng.choice(offline)
                obj = f"0/{o['slot']}/{o['port']}/{o['ont_id']}"
            else:
                obj = f"0/{self._rng.randint(10,13)}/{self._rng.randint(0,7)}"
            alarms.append({"name": name, "severity": sev, "object": obj})
        return alarms

    # ── MSAN ──────────────────────────────────────────────────────────────────

    def generate_msan_data(self, device_cfg: Dict) -> Dict:
        """Generate a complete MSAN dataset."""
        dcfg = self.cfg.demo_config
        n_ports  = int(dcfg.get("msan_port_count", 140))
        n_alarms = int(dcfg.get("alarm_count", 5))

        boards = self._msan_boards()
        ports  = self._msan_ports(boards, n_ports)
        alarms = self._msan_alarms(n_alarms, ports)

        return {
            "boards": boards,
            "ports":  ports,
            "alarms": alarms,
            "uplinks": [
                {"port": "0/10/0", "oper_state": "up", "speed": "ge"},
                {"port": "0/10/1", "oper_state": "up", "speed": "ge"},
            ],
            "system": {
                "cpu_percent": round(self._noise.uniform(7, 42), 1),
                "mem_percent": round(self._noise.uniform(21, 64), 1),
                "temperature_c": round(self._noise.uniform(33, 53), 1),
            },
            "config_snapshot": {
                "ports_with_profile_binding": sum(1 for p in ports if p.get("profile")),
                "ports_total": len(ports),
            },
            "stats": {
                "total_ports":       len(ports),
                "activated_ports":   sum(1 for p in ports if p["status"] == "activated"),
                "deactivated_ports": sum(1 for p in ports if p["status"] == "deactivated"),
                "retrain_ports":     sum(1 for p in ports if p["status"] == "retrain"),
                "idle_ports":        sum(1 for p in ports if p["status"] == "idle"),
                "active_alarms":     len(alarms),
            },
        }

    def _msan_boards(self) -> List[Dict]:
        layout = [
            (0,  "H805SCUB", "active_normal",  "control",  0),
            (1,  "H805SCUB", "standby_normal", "control",  0),
            (2,  "H835VDPE", "normal",          "vdsl",    48),
            (3,  "H835VDPE", "normal",          "vdsl",    48),
            (4,  "H835VDPE", "normal",          "vdsl",    48),
            (5,  "H831ADPE", "normal",          "adsl",    48),
            (6,  "H831ADPE", "normal",          "adsl",    48),
            (10, "H902EPUF", "normal",          "uplink",   2),
            (12, "H801PWEB", "normal",          "power",    0),
            (13, "H801PWEB", "normal",          "power",    0),
        ]
        return [
            {"slot": s, "name": n, "status": st, "type": t, "port_count": pc}
            for s, n, st, t, pc in layout
        ]

    def _msan_ports(self, boards: List[Dict], target: int) -> List[Dict]:
        svc   = [b for b in boards if b["type"] in ("vdsl", "adsl")]
        ports: List[Dict] = []
        idx   = 0

        for board in svc:
            is_vdsl = board["type"] == "vdsl"
            for p in range(board["port_count"]):
                r = self._noise.random()
                if idx < target:
                    if r < 0.82:   status = "activated"
                    elif r < 0.88: status = "deactivated"
                    elif r < 0.94: status = "retrain"
                    else:          status = "idle"
                else:
                    status = "idle"

                active = status == "activated"
                if is_vdsl:
                    profile   = self._rng.choice(["17a", "35b", "17a-v", "30a"])
                    ds_act    = round(self._noise.uniform(40, 105), 3) if active else 0.0
                    us_act    = round(self._noise.uniform(10,  52), 3) if active else 0.0
                    ds_att    = round(self._noise.uniform(60, 130), 3)
                    us_att    = round(self._noise.uniform(15,  60), 3)
                    ds_snr    = round(self._noise.uniform(5,   18), 1) if active else 0.0
                    us_snr    = round(self._noise.uniform(6,   20), 1) if active else 0.0
                    ds_atten  = round(self._noise.uniform(8,   30), 1)
                    us_atten  = round(self._noise.uniform(10,  35), 1)
                else:
                    profile   = self._rng.choice(["ADSL2+", "ADSL2", "ADSL"])
                    ds_act    = round(self._noise.uniform(2,   24), 3) if active else 0.0
                    us_act    = round(self._noise.uniform(0.4,  3), 3) if active else 0.0
                    ds_att    = round(self._noise.uniform(4,   28), 3)
                    us_att    = round(self._noise.uniform(0.5, 3.5),3)
                    ds_snr    = round(self._noise.uniform(4,   14), 1) if active else 0.0
                    us_snr    = round(self._noise.uniform(5,   16), 1) if active else 0.0
                    ds_atten  = round(self._noise.uniform(20,  55), 1)
                    us_atten  = round(self._noise.uniform(22,  58), 1)

                ports.append({
                    "frame":          0,
                    "slot":           board["slot"],
                    "port":           p,
                    "fsp":            f"0/{board['slot']}/{p}",
                    "status":         status,
                    "board_type":     board["type"],
                    "profile":        profile if active or status == "retrain" else None,
                    "ds_actual_rate": ds_act,
                    "us_actual_rate": us_act,
                    "ds_attainable":  ds_att,
                    "us_attainable":  us_att,
                    "ds_snr":         ds_snr,
                    "us_snr":         us_snr,
                    "ds_attenuation": ds_atten,
                    "us_attenuation": us_atten,
                    "ds_crc":         int(self._noise.uniform(0, 30)) if active else 0,
                    "us_crc":         int(self._noise.uniform(0, 20)) if active else 0,
                    "uptime_s":       int(self._noise.uniform(3600, 2_592_000)) if active else 0,
                    "cpe_vendor":     self._rng.choice(self.XDSL_VENDORS) if active else None,
                    "cpe_firmware":   self._rng.choice(["A2pvfbH047x6", "B2pvfbH042d3"]) if active else None,
                    "vectoring":      "on" if is_vdsl and active else "off",
                    "sra":            "on" if active else "off",
                    "bitswap":        "on" if active else "off",
                    "interleave":     "on" if active else "off",
                    "es_15m":         int(self._noise.uniform(0, 30)) if active else 0,
                    "ses_15m":        int(self._noise.uniform(0, 5)) if active else 0,
                    "uas_15m":        int(self._noise.uniform(0, 20)) if active else 0,
                })
                idx += 1
        return ports

    def _msan_alarms(self, count: int, ports: List[Dict]) -> List[Dict]:
        bad = [p for p in ports if p["status"] in ("retrain", "deactivated")]
        alarms = []
        for _ in range(count):
            name = self._rng.choice(self.MSAN_ALARMS)
            sev  = self._rng.choice(["major", "major", "minor", "warning"])
            if bad and self._noise.random() > 0.3:
                obj = self._rng.choice(bad)["fsp"]
            else:
                obj = f"0/{self._rng.randint(2,6)}/{self._rng.randint(0,47)}"
            alarms.append({"name": name, "severity": sev, "object": obj})
        return alarms


# ==============================================================================
# SECTION: AUDIT LOG
# ==============================================================================

class AuditLog:
    """
    Logs all configuration change actions for traceability.

    Entries written to audit.log as JSON lines (one entry per line).
    Phase 1: Structure in place, no write commands yet.
    Phase 2: All provisioning actions will be logged here.
    """

    def __init__(self, path: str = "audit.log", enabled: bool = True):
        self.path    = path
        self.enabled = enabled
        self._lock   = threading.Lock()

    def log(self, action: str, device_id: str, params: Dict,
            result: Dict, user: str = "system") -> None:
        """Write one audit log entry."""
        if not self.enabled:
            return
        entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "user":      user,
            "device":    device_id,
            "action":    action,
            "params":    params,
            "result":    result,
        }
        with self._lock:
            with open(self.path, "a") as f:
                f.write(json.dumps(entry) + "\n")


# ==============================================================================
# SECTION: DEVICE COLLECTOR
# ==============================================================================

class DeviceCollector:
    """
    Background polling engine.  Iterates over all configured devices and
    updates shared state.  A failure on one device does not block others.
    """

    CACHE_FILE = "/opt/oltmon/poll_cache.json"

    def __init__(self, cfg: ConfigLoader, demo_gen: DemoDataGenerator):
        self.cfg       = cfg
        self.demo_gen  = demo_gen
        self._data:    Dict[str, Any] = self._load_cache()
        self._lock     = threading.Lock()
        self._stop     = threading.Event()
        self._thread:  Optional[threading.Thread] = None
        self._next_poll = datetime.now(timezone.utc)
        self.log       = logging.getLogger("collector")

    def _load_cache(self) -> Dict:
        try:
            with open(self.CACHE_FILE) as f:
                data = json.load(f)
            logging.getLogger("collector").info(f"Loaded cache from {self.CACHE_FILE}")
            return data
        except Exception:
            return {}

    def _save_cache(self, data: Dict) -> None:
        try:
            with open(self.CACHE_FILE, "w") as f:
                json.dump(data, f)
        except Exception as exc:
            logging.getLogger("collector").warning(f"Cache write failed: {exc}")

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, daemon=True, name="collector")
        self._thread.start()
        self.log.info("Collector started")

    def stop(self) -> None:
        self._stop.set()

    def get_data(self) -> Dict:
        with self._lock:
            return dict(self._data)

    @property
    def next_poll(self) -> datetime:
        return self._next_poll

    def poll_now(self) -> None:
        """Trigger an immediate re-poll in a background thread."""
        threading.Thread(target=self._poll_all, daemon=True, name="poll_now").start()

    def _loop(self) -> None:
        self._poll_all()
        while not self._stop.wait(timeout=self.cfg.polling_interval):
            self._poll_all()

    def _poll_all(self) -> None:
        now = datetime.now(timezone.utc)
        results: Dict[str, Any] = {}
        for dev in self.cfg.devices:
            self.log.info(f"Polling {dev['id']} ({dev['type']})")
            results[dev["id"]] = self._poll_device(dev, now)
        with self._lock:
            self._data = results
        self._save_cache(results)
        self._next_poll = now + timedelta(seconds=self.cfg.polling_interval)
        self.log.info(f"Poll done. Next at {self._next_poll:%H:%M:%S}")

    def _poll_device(self, dev: Dict, now: datetime) -> Dict:
        base: Dict[str, Any] = {
            "id":       dev["id"],
            "name":     dev.get("name", dev["id"]),
            "type":     dev["type"],
            "model":    dev.get("model", "Unknown"),
            "host":     dev.get("host", ""),
            "location": dev.get("location", ""),
            "status":   "ok",
            "last_poll": now.isoformat(),
            "error":    None,
            "data":     {},
        }
        if self.cfg.demo_mode:
            try:
                if dev["type"] == "olt":
                    base["data"] = self.demo_gen.generate_olt_data(dev)
                elif dev["type"] == "msan":
                    base["data"] = self.demo_gen.generate_msan_data(dev)
            except Exception as exc:
                base["status"] = "error"
                base["error"]  = str(exc)
                self.log.exception(f"Demo error for {dev['id']}")
        else:
            try:
                base["data"] = self._ssh_poll(dev)
            except Exception as exc:
                base["status"] = "error"
                base["error"]  = str(exc)
                self.log.exception(f"SSH poll failed for {dev['id']}: {exc}")
        return base

    def _ssh_poll(self, dev: Dict) -> Dict:
        jump = self.cfg.jump_host if self.cfg.jump_host.get("enabled") else None
        with HuaweiSSHClient(dev, jump) as ssh:
            if dev["type"] == "olt":
                return collect_olt_data(OLTCommands(ssh), OLTParser, self.log)
            return collect_msan_data(MSANCommands(ssh), MSANParser, self.log)

    def _collect_olt(self, ssh: HuaweiSSHClient) -> Dict:
        cmds   = OLTCommands(ssh)
        boards = OLTParser.parse_boards(cmds.get_boards())
        all_onts: List[Dict] = []

        for board in [b for b in boards if b["type"] in ("gpon", "xgspon")]:
            slot = board["slot"]
            try:
                onts = OLTParser.parse_onts(cmds.get_onts(slot))
                for port in {o["port"] for o in onts}:
                    try:
                        opt = OLTParser.parse_optical(cmds.get_optical_info(slot, port), slot, port)
                        opt_map = {o["ont_id"]: o for o in opt}
                        for o in onts:
                            if o["port"] == port and o["ont_id"] in opt_map:
                                o["rx_power"] = opt_map[o["ont_id"]]["rx_power"]
                                o["tx_power"] = opt_map[o["ont_id"]]["tx_power"]
                    except Exception:
                        pass
                all_onts.extend(onts)
            except Exception as exc:
                self.log.warning(f"OLT slot {slot}: {exc}")

        autofind     = OLTParser.parse_autofind(cmds.get_autofind())
        service_ports = OLTParser.parse_service_ports(cmds.get_service_ports())
        alarms        = OLTParser.parse_alarms(cmds.get_alarms())
        online        = sum(1 for o in all_onts if o["status"] == "online")
        return {
            "boards":        boards,
            "onts":          all_onts,
            "autofind":      autofind,
            "service_ports": service_ports,
            "alarms":        alarms,
            "stats": {
                "total_onts":    len(all_onts),
                "online_onts":   online,
                "offline_onts":  len(all_onts) - online,
                "pending_onts":  len(autofind),
                "active_alarms": len(alarms),
            },
        }

    def _collect_msan(self, ssh: HuaweiSSHClient) -> Dict:
        cmds   = MSANCommands(ssh)
        boards = MSANParser.parse_boards(cmds.get_boards())
        ports: List[Dict] = []

        for board in [b for b in boards if b["type"] in ("vdsl", "adsl")]:
            slot = board["slot"]
            try:
                slot_ports = MSANParser.parse_port_state(cmds.get_port_state(slot), slot)
                for p in slot_ports:
                    p["board_type"] = board["type"]
                    if p["status"] in ("activated", "activating", "showtime"):
                        try:
                            p.update(MSANParser.parse_line_data(
                                cmds.get_line_data(slot, p["port"]), slot, p["port"]))
                        except Exception:
                            pass
                ports.extend(slot_ports)
            except Exception as exc:
                self.log.warning(f"MSAN slot {slot}: {exc}")

        alarms = MSANParser.parse_alarms(cmds.get_alarms())
        return {
            "boards": boards,
            "ports":  ports,
            "alarms": alarms,
            "stats": {
                "total_ports":       len(ports),
                "activated_ports":   sum(1 for p in ports if p["status"] == "activated"),
                "deactivated_ports": sum(1 for p in ports if p["status"] == "deactivated"),
                "retrain_ports":     sum(1 for p in ports if p["status"] == "retrain"),
                "idle_ports":        sum(1 for p in ports if p["status"] == "idle"),
                "active_alarms":     len(alarms),
            },
        }


# ==============================================================================
# SECTION: HTML DASHBOARD TEMPLATE
# ==============================================================================

# The template is a plain string (not an f-string) — no escaping needed.
# All data is loaded client-side via GET /api/data.
HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Lab Dashboard — OLT + MSAN</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#080d16;--bg2:#0d1525;--card:#111827;--card2:#0f1d2e;
  --border:#1f2d40;--border2:#273548;
  --magenta:#E20074;--mg-dim:rgba(226,0,116,.12);--mg-glow:rgba(226,0,116,.3);
  --text:#e2e8f0;--muted:#64748b;--muted2:#94a3b8;
  --green:#22c55e;--yellow:#f59e0b;--red:#ef4444;--blue:#3b82f6;
  --purple:#8b5cf6;--pink:#ec4899;--orange:#f97316;--cyan:#06b6d4;
}
body{font-family:'JetBrains Mono',ui-monospace,'Cascadia Code','Source Code Pro',Menlo,Consolas,'Courier New',monospace;background:var(--bg);color:var(--text);min-height:100vh;font-size:13px}

/* ── Header ── */
.hdr{background:var(--card);border-bottom:2px solid var(--magenta);padding:.8rem 1.4rem;
  display:flex;align-items:center;gap:.9rem;position:sticky;top:0;z-index:100;
  box-shadow:0 4px 24px rgba(0,0,0,.5),0 2px 0 var(--mg-dim);flex-wrap:wrap}
.hdr-logo{font-size:1.5rem;line-height:1}
.hdr-title{font-size:1.1rem;font-weight:800;letter-spacing:-.02em}
.hdr-title span{color:var(--magenta)}
.live{display:flex;align-items:center;gap:.4rem;font-size:.7rem;color:var(--muted2)}
.live-dot{width:8px;height:8px;border-radius:50%;background:var(--green);
  box-shadow:0 0 8px rgba(34,197,94,.6);animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.3}}
.hdr-time{margin-left:auto;font-size:.72rem;color:var(--muted)}
.btn-poll{background:var(--magenta);color:#fff;border:none;padding:.38rem .9rem;
  border-radius:.4rem;cursor:pointer;font-family:inherit;font-size:.72rem;font-weight:700;
  transition:opacity .2s}
.btn-poll:hover{opacity:.8}
.demo-badge{background:rgba(249,115,22,.15);border:1px solid rgba(249,115,22,.4);
  color:var(--orange);font-size:.65rem;padding:.2rem .6rem;border-radius:.3rem}

/* ── Tab bar ── */
.tabs{background:var(--card2);border-bottom:1px solid var(--border);
  padding:0 1.4rem;display:flex;gap:0;overflow-x:auto}
.tab{padding:.7rem 1.2rem;cursor:pointer;font-size:.75rem;font-weight:600;
  color:var(--muted2);border-bottom:2px solid transparent;white-space:nowrap;
  transition:color .15s,border-color .15s;user-select:none}
.tab:hover{color:var(--text)}
.tab.active{color:var(--magenta);border-bottom-color:var(--magenta)}
.tab-badge{background:var(--magenta);color:#fff;border-radius:999px;
  font-size:.6rem;padding:.05rem .35rem;margin-left:.35rem;font-weight:800}

/* ── Sub-tab bar ── */
.subtabs{display:flex;gap:.3rem;padding:.75rem 1.4rem .4rem;overflow-x:auto}
.stab{padding:.32rem .85rem;cursor:pointer;font-size:.7rem;border-radius:.4rem;
  color:var(--muted2);border:1px solid transparent;transition:all .15s;white-space:nowrap}
.stab:hover{color:var(--text);border-color:var(--border2)}
.stab.active{background:var(--mg-dim);border-color:var(--magenta);color:var(--magenta)}

/* ── Page content ── */
.page{padding:1rem 1.4rem 2rem;display:flex;flex-direction:column;gap:.9rem}

/* ── Stats pills ── */
.stats-bar{display:flex;flex-wrap:wrap;gap:.6rem}
.pill{background:var(--card);border:1px solid var(--border2);border-radius:.6rem;
  padding:.55rem 1rem;text-align:center;min-width:80px}
.pill .val{font-size:1.8rem;font-weight:800;line-height:1;font-variant-numeric:tabular-nums}
.pill .lbl{font-size:.58rem;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin-top:.2rem}
.pill.warn{border-color:rgba(239,68,68,.4)}

/* ── Device cards ── */
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:.8rem}
.dcard{background:var(--card);border:1px solid var(--border);border-radius:.75rem;padding:1rem}
.dcard-header{display:flex;align-items:center;gap:.6rem;margin-bottom:.75rem}
.dcard-status{width:10px;height:10px;border-radius:50%;flex-shrink:0}
.dcard-name{font-weight:800;font-size:.95rem}
.dcard-model{font-size:.68rem;color:var(--muted);margin-left:auto}
.dcard-ip{font-size:.68rem;color:var(--muted2)}
.dcard-metrics{display:grid;grid-template-columns:1fr 1fr;gap:.4rem}
.dm{background:var(--bg2);border-radius:.4rem;padding:.45rem .6rem}
.dm .dv{font-size:1.2rem;font-weight:700}
.dm .dl{font-size:.6rem;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
.dcard-footer{margin-top:.75rem;font-size:.62rem;color:var(--muted);border-top:1px solid var(--border);padding-top:.5rem}

/* ── Countdown bar ── */
.cbar-wrap{background:var(--card);border:1px solid var(--border);border-radius:.5rem;
  padding:.6rem 1rem;display:flex;align-items:center;gap:.8rem}
.cbar-track{flex:1;height:5px;background:var(--border2);border-radius:3px;overflow:hidden}
.cbar-fill{height:100%;background:var(--magenta);transition:width .9s linear}
.cbar-lbl{font-size:.68rem;color:var(--muted2);white-space:nowrap}

/* ── Global search ── */
.search-box{position:relative;max-width:420px}
.search-box input{width:100%;background:var(--card);border:1px solid var(--border2);
  color:var(--text);padding:.5rem .5rem .5rem 2.2rem;border-radius:.5rem;
  font-family:inherit;font-size:.8rem;outline:none}
.search-box input:focus{border-color:var(--magenta)}
.search-icon{position:absolute;left:.65rem;top:50%;transform:translateY(-50%);color:var(--muted);font-size:.9rem}
.search-results{margin-top:.6rem;font-size:.7rem;color:var(--muted)}

/* ── Section card ── */
.section{background:var(--card);border:1px solid var(--border);border-radius:.75rem;overflow:hidden}
.section-hdr{padding:.65rem 1rem;border-bottom:1px solid var(--border);
  font-size:.72rem;font-weight:700;color:var(--muted2);text-transform:uppercase;
  letter-spacing:.08em;display:flex;align-items:center;gap:.5rem}

/* ── Table ── */
.tbl-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:.75rem}
th{padding:.5rem .75rem;text-align:left;font-size:.62rem;text-transform:uppercase;
  letter-spacing:.07em;color:var(--muted);border-bottom:1px solid var(--border);
  white-space:nowrap;font-weight:600}
td{padding:.45rem .75rem;border-bottom:1px solid var(--border);vertical-align:middle}
tr:last-child td{border-bottom:none}
tr:hover td{background:rgba(255,255,255,.02)}
.no-data{text-align:center;padding:2rem;color:var(--muted);font-size:.75rem}

/* ── Badges / status ── */
.badge{display:inline-block;padding:.15rem .5rem;border-radius:.3rem;font-size:.65rem;font-weight:700}
.b-online,.b-activated,.b-normal,.b-active_normal{background:rgba(34,197,94,.15);color:var(--green)}
.b-offline,.b-deactivated,.b-failed{background:rgba(239,68,68,.15);color:var(--red)}
.b-retrain,.b-training,.b-pending{background:rgba(245,158,11,.15);color:var(--yellow)}
.b-idle,.b-standby_normal{background:rgba(100,116,139,.15);color:var(--muted2)}
.b-critical{background:rgba(239,68,68,.2);color:#f87171}
.b-major{background:rgba(249,115,22,.15);color:var(--orange)}
.b-minor{background:rgba(245,158,11,.12);color:var(--yellow)}
.b-warning{background:rgba(100,116,139,.12);color:var(--muted2)}
.b-unknown,.b-xgspon,.b-gpon,.b-vdsl,.b-adsl,.b-uplink,.b-power,.b-control{
  font-weight:700;font-size:.65rem;padding:.15rem .45rem;border-radius:.25rem;display:inline-block}
.b-gpon   {background:rgba(59,130,246,.15);color:var(--blue)}
.b-xgspon {background:rgba(139,92,246,.15);color:var(--purple)}
.b-vdsl   {background:rgba(236,72,153,.15);color:var(--pink)}
.b-adsl   {background:rgba(249,115,22,.15);color:var(--orange)}
.b-control{background:rgba(6,182,212,.15);color:var(--cyan)}
.b-uplink {background:rgba(34,197,94,.15);color:var(--green)}
.b-power  {background:rgba(245,158,11,.15);color:var(--yellow)}

/* ── Power level colors ── */
.pwr-good{color:var(--green)}
.pwr-warn{color:var(--yellow)}
.pwr-bad {color:var(--red)}

/* ── SNR / CRC quality ── */
.q-good{color:var(--green)}
.q-warn{color:var(--yellow)}
.q-bad {color:var(--red)}
.q-na  {color:var(--muted)}

/* ── Chassis grid ── */
.chassis{padding:.8rem 1rem}
.chassis-grid{display:grid;gap:5px}
.slot-card{border-radius:.35rem;padding:.4rem .5rem;cursor:pointer;
  border:1px solid rgba(255,255,255,.06);transition:filter .15s,border-color .15s;
  min-height:52px;display:flex;flex-direction:column;justify-content:space-between}
.slot-card:hover{filter:brightness(1.25);border-color:rgba(255,255,255,.2)}
.slot-card.empty{background:rgba(255,255,255,.02);cursor:default;border-style:dashed}
.slot-card.empty:hover{filter:none;border-color:rgba(255,255,255,.06)}
.slot-type-gpon   {background:rgba(59,130,246,.12);border-color:rgba(59,130,246,.25)}
.slot-type-xgspon {background:rgba(139,92,246,.12);border-color:rgba(139,92,246,.25)}
.slot-type-vdsl   {background:rgba(236,72,153,.12);border-color:rgba(236,72,153,.25)}
.slot-type-adsl   {background:rgba(249,115,22,.12);border-color:rgba(249,115,22,.25)}
.slot-type-control{background:rgba(6,182,212,.10);border-color:rgba(6,182,212,.2)}
.slot-type-uplink {background:rgba(34,197,94,.10);border-color:rgba(34,197,94,.2)}
.slot-type-power  {background:rgba(245,158,11,.10);border-color:rgba(245,158,11,.2)}
.slot-num{font-size:.58rem;color:var(--muted);font-weight:700}
.slot-name{font-size:.72rem;font-weight:800;line-height:1.1}
.slot-pc{font-size:.58rem;color:var(--muted2)}
.slot-dots{display:flex;flex-wrap:wrap;gap:2px;margin-top:3px}
.dot{width:6px;height:6px;border-radius:1px}
.dot-on {background:var(--green)}
.dot-off{background:var(--red)}
.dot-idle{background:var(--border2)}
.dot-re {background:var(--yellow)}

/* ── Filter bar ── */
.filter-bar{display:flex;gap:.5rem;flex-wrap:wrap;padding:.6rem 1rem;border-bottom:1px solid var(--border)}
.filter-bar input,.filter-bar select{
  background:var(--bg2);border:1px solid var(--border2);color:var(--text);
  padding:.3rem .6rem;border-radius:.35rem;font-family:inherit;font-size:.72rem;outline:none}
.filter-bar input:focus,.filter-bar select:focus{border-color:var(--magenta)}

/* ── Phase 2 disabled button ── */
.btn-ph2{background:var(--border2);color:var(--muted);border:none;padding:.25rem .65rem;
  border-radius:.3rem;font-family:inherit;font-size:.65rem;cursor:not-allowed;
  font-weight:700;opacity:.55}

/* ── Modal (port drill-down) ── */
.overlay{display:none;position:fixed;inset:0;background:rgba(0,0,0,.75);z-index:200;
  align-items:center;justify-content:center}
.overlay.open{display:flex}
.modal{background:var(--card);border:1px solid var(--border2);border-radius:.75rem;
  padding:1.2rem;max-width:900px;width:95%;max-height:85vh;overflow-y:auto}
.modal-hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:1rem}
.modal-title{font-weight:800;font-size:1rem}
.btn-close{background:none;border:1px solid var(--border2);color:var(--muted2);
  padding:.25rem .6rem;border-radius:.3rem;cursor:pointer;font-family:inherit;font-size:.75rem}
.port-grid{display:grid;gap:4px;margin-bottom:1rem}
.port-card{background:var(--bg2);border:1px solid var(--border);border-radius:.3rem;
  padding:.4rem .5rem;font-size:.68rem;cursor:pointer;transition:border-color .15s}
.port-card:hover{border-color:var(--magenta)}
.port-num{font-weight:700;font-size:.62rem;color:var(--muted)}
.port-onts{font-size:.7rem;margin-top:.15rem}

/* ── Misc ── */
.tag{display:inline-block;font-size:.6rem;padding:.1rem .4rem;border-radius:.25rem;
  background:rgba(255,255,255,.05);border:1px solid var(--border2);color:var(--muted2)}
</style>
</head>
<body>

<!-- Header -->
<div class="hdr">
  <div class="hdr-logo">&#128225;</div>
  <div>
    <div class="hdr-title">Lab <span>Dashboard</span></div>
    <div style="font-size:.65rem;color:var(--muted)">OLT + MSAN Monitoring</div>
  </div>
  <div class="live"><div class="live-dot"></div><span>LIVE</span></div>
  <span id="demoBadge" class="demo-badge" style="display:none">DEMO</span>
  <button class="btn-poll" onclick="triggerPoll()">&#8635; Poll Now</button>
  <div class="hdr-time" id="hdrTime">—</div>
</div>

<!-- Tabs -->
<div class="tabs" id="tabBar"></div>

<!-- Content -->
<div id="content"><div class="page" style="padding-top:3rem;text-align:center;color:var(--muted)">Daten werden geladen…</div></div>

<!-- Slot drill-down modal -->
<div class="overlay" id="overlay" onclick="if(event.target===this)closeModal()">
  <div class="modal">
    <div class="modal-hdr">
      <div class="modal-title" id="modalTitle">Slot Details</div>
      <button class="btn-close" onclick="closeModal()">&#10005; Close</button>
    </div>
    <div id="modalBody"></div>
  </div>
</div>

<script>
"use strict";

// ── Error handlers ────────────────────────────────────────────────────────────
function _showErr(msg) {
  var el = document.getElementById('content');
  if (el) el.innerHTML = '<div class="page"><div style="color:#ef4444;font-size:.85rem;padding:1rem;background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.3);border-radius:.5rem;white-space:pre-wrap"><b>Fehler:</b><br>' + String(msg) + '</div></div>';
}
window.onerror = function(msg, src, line, col, err) {
  _showErr(msg + ' | ' + src + ':' + line + (err && err.stack ? ' | ' + err.stack : ''));
};
window.addEventListener('unhandledrejection', function(e) {
  _showErr('Unhandled Promise: ' + (e.reason && (e.reason.stack || e.reason.message || e.reason)));
});

// ── State ────────────────────────────────────────────────────────────────────
let D = null;          // API data
let TAB = 'overview';  // active main tab
let STAB = {};         // active sub-tab per device
let SEARCH = '';       // global CPE search
let LINE_FILTER = {};  // per-device status filter
let COUNTDOWN = 0;
let _cInterval = null;
let _refreshPending = false;

// ── Init ─────────────────────────────────────────────────────────────────────
fetchData();

function fetchData() {
  _refreshPending = false;
  fetch('/api/data')
    .then(r => r.json())
    .then(data => {
      D = data;
      try { render(); } catch(e) { _showErr('render() error: ' + (e.stack || e.message || e)); }
    })
    .catch(e => _showErr('Fetch-Fehler: ' + (e.stack || e.message || String(e))));
}

function triggerPoll() {
  fetch('/api/poll', {method:'POST'}).then(() => setTimeout(fetchData, 1200));
}

// ── Countdown ─────────────────────────────────────────────────────────────────
function startCountdown() {
  if (_cInterval) clearInterval(_cInterval);
  if (!D) return;
  const next = parseUtcIso(D.next_poll);
  function tick() {
    const secs = Math.max(0, Math.round((next - Date.now()) / 1000));
    COUNTDOWN = secs;
    const total = Math.max(1, Number(D.polling_interval) || 300);
    const pct   = Math.max(0, Math.min(100, (1 - secs / total) * 100));
    const fill  = document.getElementById('cbarFill');
    const lbl   = document.getElementById('cbarLbl');
    if (fill) fill.style.width = pct + '%';
    if (lbl)  lbl.textContent  = secs > 0 ? 'Next poll in ' + fmtSec(secs) : 'Polling…';
    if (secs <= 0 && !_refreshPending) {
      _refreshPending = true;
      clearInterval(_cInterval);
      setTimeout(fetchData, 800);
    }
  }
  tick();
  _cInterval = setInterval(tick, 1000);
}

// ── Render ────────────────────────────────────────────────────────────────────
function render() {
  if (!D) return;
  const now = new Date();
  document.getElementById('hdrTime').textContent = now.toLocaleTimeString('de-DE');
  const demo = document.getElementById('demoBadge');
  if (demo) demo.style.display = D.demo_mode ? '' : 'none';

  buildTabs();
  renderContent();
}

function buildTabs() {
  const bar = document.getElementById('tabBar');
  let html = tabBtn('overview', '&#127968; Overview');
  (D.devices || []).forEach(d => {
    const icon = d.type === 'olt' ? '&#128303;' : '&#128225;';
    const alarms = (d.data && d.data.stats) ? d.data.stats.active_alarms : 0;
    const badge  = alarms > 0 ? `<span class="tab-badge">${alarms}</span>` : '';
    html += tabBtn(d.id, `${icon} ${d.name}${badge}`);
  });
  bar.innerHTML = html;
}

function tabBtn(id, label) {
  const cls = TAB === id ? 'tab active' : 'tab';
  return `<div class="${cls}" onclick="switchTab('${id}')">${label}</div>`;
}

function switchTab(id) {
  TAB = id;
  render();
}

function switchStab(devId, sub) {
  STAB[devId] = sub;
  renderContent();
}

function renderContent() {
  const el = document.getElementById('content');
  if (!D) { el.innerHTML = '<div class="page"><div class="no-data">Loading…</div></div>'; return; }

  if (TAB === 'overview') {
    el.innerHTML = renderOverview();
  } else {
    const dev = (D.devices || []).find(d => d.id === TAB);
    if (!dev) { el.innerHTML = '<div class="page"><div class="no-data">Device not found</div></div>'; return; }
    if (dev.type === 'olt')  el.innerHTML = renderOLT(dev);
    if (dev.type === 'msan') el.innerHTML = renderMSAN(dev);
  }

  // Re-attach countdown refs
  startCountdown();
}

// ── Overview ──────────────────────────────────────────────────────────────────
function renderOverview() {
  const devs = D.devices || [];
  // Aggregate stats
  let total=0, online=0, offline=0, pending=0, alarms=0;
  devs.forEach(d => {
    if (!d.data || !d.data.stats) return;
    const s = d.data.stats;
    if (d.type === 'olt') {
      total   += s.total_onts   || 0;
      online  += s.online_onts  || 0;
      offline += s.offline_onts || 0;
      pending += s.pending_onts || 0;
    } else {
      total   += s.total_ports       || 0;
      online  += s.activated_ports   || 0;
      offline += (s.deactivated_ports||0) + (s.retrain_ports||0);
    }
    alarms += s.active_alarms || 0;
  });

  let html = '<div class="page">';

  // Stats pills
  html += `<div class="stats-bar">
    ${pill(total,  'Total CPEs')}
    ${pill(online, 'Online/Active','--green')}
    ${pill(offline,'Offline',offline>0?'--red':null)}
    ${pill(pending,'Pending',pending>0?'--yellow':null)}
    ${pill(alarms, 'Alarms',alarms>0?'--red':null)}
  </div>`;

  // Countdown bar
  html += `<div class="cbar-wrap">
    <span style="font-size:.7rem;color:var(--muted2)">&#128337;</span>
    <div class="cbar-track"><div class="cbar-fill" id="cbarFill" style="width:0%"></div></div>
    <span class="cbar-lbl" id="cbarLbl">…</span>
  </div>`;

  // Global search
  html += `<div>
    <div class="search-box">
      <span class="search-icon">&#128269;</span>
      <input id="gSearch" type="text" placeholder="CPE Suche: SN, Vendor, Modell, Port…"
        value="${escHtml(SEARCH)}" oninput="SEARCH=this.value;renderSearchResults()">
    </div>
    <div class="search-results" id="searchResults"></div>
  </div>`;

  // Device cards
  html += '<div class="cards">';
  devs.forEach(d => { html += deviceCard(d); });
  html += '</div>';

  // Per-device overview sections
  devs.forEach(d => {
    if (!d.data) return;
    if (d.type === 'olt')  html += overviewOLT(d);
    if (d.type === 'msan') html += overviewMSAN(d);
  });

  html += '</div>';
  return html;
}

function overviewOLT(dev) {
  const data  = dev.data || {};
  const onts  = data.onts || [];
  const s     = data.stats || {};
  const sys   = data.system || {};
  const upl   = data.uplinks || [];
  const cfgs  = data.config_snapshot || {};
  const lastP = dev.last_poll ? new Date(dev.last_poll).toLocaleTimeString('de-DE') : '—';
  if (!onts.length) return '';

  // Sort: offline first, then online; within each group by fsp
  const sorted = [...onts].sort((a,b) => {
    if (a.status !== b.status) return a.status === 'online' ? 1 : -1;
    return (a.fsp||'').localeCompare(b.fsp||'');
  });

  let html = `<div class="section">
    <div class="section-hdr">
      &#128303; ${escHtml(dev.name)} — ONT Übersicht
      <span style="margin-left:auto;font-weight:400;font-size:.65rem;color:var(--muted)">
        ${s.online_onts||0} online &nbsp;/&nbsp; ${s.offline_onts||0} offline &nbsp;/&nbsp; ${s.pending_onts||0} pending &nbsp;|&nbsp; Poll: ${lastP}
      </span>
      <span style="margin-left:.8rem;font-size:.65rem;color:var(--magenta);cursor:pointer"
        onclick="switchTab('${dev.id}')">Details &rsaquo;</span>
    </div>`;
  html += `<div style="padding:.5rem 1rem;border-bottom:1px solid var(--border);font-size:.7rem;color:var(--muted2)">
    CPU: <b>${sys.cpu_percent != null ? fmtNum(sys.cpu_percent,1)+'%' : '—'}</b> &nbsp;|&nbsp;
    MEM: <b>${sys.mem_percent != null ? fmtNum(sys.mem_percent,1)+'%' : '—'}</b> &nbsp;|&nbsp;
    Temp: <b>${sys.temperature_c != null ? fmtNum(sys.temperature_c,1)+'°C' : '—'}</b> &nbsp;|&nbsp;
    Uplinks up: <b>${upl.filter(u => (u.oper_state||'').includes('up')).length}/${upl.length}</b> &nbsp;|&nbsp;
    Profile bound: <b>${cfgs.onts_with_profile_binding != null ? cfgs.onts_with_profile_binding : '—'}/${cfgs.onts_total != null ? cfgs.onts_total : '—'}</b>
  </div>`;
  html += '<div class="tbl-wrap"><table>';
  html += '<tr><th>SN</th><th>Vendor</th><th>Modell</th><th>FSP</th><th>Status</th><th>Run</th><th>Cfg/Match</th><th>Rx (dBm)</th><th>Uptime</th></tr>';
  sorted.slice(0, 100).forEach(o => {
    html += `<tr>
      <td style="font-weight:700;font-size:.72rem;letter-spacing:.03em">${escHtml(o.sn)}</td>
      <td>${escHtml(o.vendor||'—')}</td>
      <td style="font-size:.7rem">${escHtml(o.model||'—')}</td>
      <td><span class="tag">${escHtml(o.fsp)}</span></td>
      <td>${badge(o.status)}</td>
      <td>${o.run_state ? `<span class="tag">${escHtml(o.run_state)}</span>` : '—'}</td>
      <td style="font-size:.75em">${o.config_state||'—'}/${o.match_state||'—'}</td>
      <td>${fmtPower(o.rx_power)}</td>
      <td>${fmtUptime(o.uptime_s)}</td>
    </tr>`;
  });
  if (onts.length > 100) {
    html += `<tr><td colspan="9" class="no-data" style="color:var(--muted)">
      … ${onts.length - 100} weitere ONTs — <span style="color:var(--magenta);cursor:pointer" onclick="switchTab('${dev.id}')">vollständige Liste im OLT-Tab</span>
    </td></tr>`;
  }
  html += '</table></div></div>';

  // Pending / Autofind ONTs section
  const pend = data.autofind || [];
  if (pend.length > 0) {
    html += `<div class="section" style="margin-top:.5rem">
      <div class="section-hdr" style="color:var(--yellow)">
        &#9888; Pending ONTs — nicht konfiguriert (${pend.length})
        <span style="margin-left:auto;font-size:.65rem;font-weight:400;color:var(--magenta);cursor:pointer"
          onclick="switchTab('${dev.id}');switchStab('${dev.id}','pending')">Pending-Tab &rsaquo;</span>
      </div>
      <div class="tbl-wrap"><table>
        <tr><th>SN</th><th>Vendor</th><th>Modell</th><th>FSP</th><th>Gefunden</th></tr>`;
    pend.forEach(p => {
      html += `<tr>
        <td style="font-weight:700">${escHtml(p.sn)}</td>
        <td>${escHtml(p.vendor||'—')}</td>
        <td>${escHtml(p.model||'—')}</td>
        <td><span class="tag">${escHtml(p.fsp)}</span></td>
        <td style="color:var(--muted);font-size:.8em">${escHtml(p.found_at||'—')}</td>
      </tr>`;
    });
    html += '</table></div></div>';
  }

  // Service Ports / VLAN summary
  const sps = data.service_ports || [];
  if (sps.length > 0) {
    const ontMap = {};
    onts.forEach(o => { ontMap[`${o.fsp}/${o.ont_id}`] = o.sn; });
    const sorted2 = [...sps].sort((a,b) => a.vlan_id - b.vlan_id);
    html += `<div class="section" style="margin-top:.5rem">
      <div class="section-hdr">
        VLAN / Service Ports (${sps.length})
        <span style="margin-left:auto;font-size:.65rem;font-weight:400;color:var(--magenta);cursor:pointer"
          onclick="switchTab('${dev.id}');switchStab('${dev.id}','vlans')">VLANs-Tab &rsaquo;</span>
      </div>
      <div class="tbl-wrap"><table>
        <tr><th>VLAN</th><th>FSP</th><th>ONT ID</th><th>ONT SN</th><th>Status</th></tr>`;
    sorted2.slice(0, 50).forEach(sp => {
      const sn = ontMap[`${sp.fsp}/${sp.ont_id}`] || '—';
      const stCls = sp.state === 'up' ? 'q-good' : 'q-bad';
      html += `<tr>
        <td style="font-weight:700"><span class="tag">${sp.vlan_id}</span></td>
        <td><span class="tag">${escHtml(sp.fsp)}</span></td>
        <td>${sp.ont_id}</td>
        <td style="font-size:.8em">${escHtml(sn)}</td>
        <td><span class="${stCls}">${escHtml(sp.state)}</span></td>
      </tr>`;
    });
    if (sps.length > 50) {
      html += `<tr><td colspan="5" class="no-data" style="color:var(--muted)">… ${sps.length-50} weitere — <span style="color:var(--magenta);cursor:pointer" onclick="switchTab('${dev.id}');switchStab('${dev.id}','vlans')">alle im VLANs-Tab</span></td></tr>`;
    }
    html += '</table></div></div>';
  }

  return html;
}

function overviewMSAN(dev) {
  const data  = dev.data || {};
  const ports = data.ports || [];
  const boards= data.boards || [];
  const s     = data.stats || {};
  const sys   = data.system || {};
  const upl   = data.uplinks || [];
  const cfgs  = data.config_snapshot || {};
  const lastP = dev.last_poll ? new Date(dev.last_poll).toLocaleTimeString('de-DE') : '—';
  if (!ports.length && !boards.length) return '';

  // Group ports by slot
  const bySlot = {};
  ports.forEach(p => {
    if (!bySlot[p.slot]) bySlot[p.slot] = [];
    bySlot[p.slot].push(p);
  });

  let html = `<div class="section">
    <div class="section-hdr">
      &#128225; ${escHtml(dev.name)} — DSL Port Übersicht
      <span style="margin-left:auto;font-weight:400;font-size:.65rem;color:var(--muted)">
        ${s.activated_ports||0} activated &nbsp;/&nbsp; ${s.total_ports||0} total &nbsp;|&nbsp; Poll: ${lastP}
      </span>
      <span style="margin-left:.8rem;font-size:.65rem;color:var(--magenta);cursor:pointer"
        onclick="switchTab('${dev.id}')">Details &rsaquo;</span>
    </div>`;
  html += `<div style="padding:.5rem 1rem;border-bottom:1px solid var(--border);font-size:.7rem;color:var(--muted2)">
    CPU: <b>${sys.cpu_percent != null ? fmtNum(sys.cpu_percent,1)+'%' : '—'}</b> &nbsp;|&nbsp;
    MEM: <b>${sys.mem_percent != null ? fmtNum(sys.mem_percent,1)+'%' : '—'}</b> &nbsp;|&nbsp;
    Temp: <b>${sys.temperature_c != null ? fmtNum(sys.temperature_c,1)+'°C' : '—'}</b> &nbsp;|&nbsp;
    Uplinks up: <b>${upl.filter(u => (u.oper_state||'').includes('up')).length}/${upl.length}</b> &nbsp;|&nbsp;
    Profile bound: <b>${cfgs.ports_with_profile_binding != null ? cfgs.ports_with_profile_binding : '—'}/${cfgs.ports_total != null ? cfgs.ports_total : '—'}</b>
  </div>`;

  // Board/slot summary
  html += '<div style="padding:.6rem 1rem;display:flex;flex-wrap:wrap;gap:.5rem;border-bottom:1px solid var(--border)">';
  boards.filter(b => b.type==='vdsl'||b.type==='adsl').forEach(b => {
    const sp = bySlot[b.slot] || [];
    const act = sp.filter(p=>p.status==='activated').length;
    const tot = sp.length;
    html += `<div style="background:var(--bg2);border:1px solid var(--border2);border-radius:.4rem;padding:.35rem .7rem;font-size:.7rem;cursor:pointer" onclick="switchTab('${dev.id}')">
      <span style="color:var(--muted);font-size:.62rem">Slot ${b.slot} ${escHtml(b.name)}</span><br>
      <span style="color:var(--green);font-weight:700">${act}</span>
      <span style="color:var(--muted)">/ ${tot} activated</span>
    </div>`;
  });
  html += '</div>';

  // Port table — show activated first
  const sorted = [...ports].sort((a,b) => {
    if (a.status !== b.status) return a.status === 'activated' ? -1 : 1;
    return (a.fsp||'').localeCompare(b.fsp||'');
  });
  html += '<div class="tbl-wrap"><table>';
  html += '<tr><th>Port (FSP)</th><th>Typ</th><th>Status</th><th>DS Rate</th><th>US Rate</th><th>DS SNR</th><th>US SNR</th><th>Vect</th><th>SRA</th></tr>';
  sorted.slice(0, 100).forEach(p => {
    html += `<tr>
      <td><span class="tag">${escHtml(p.fsp)}</span></td>
      <td><span class="b-${p.board_type||'vdsl'}">${(p.board_type||'VDSL').toUpperCase()}</span></td>
      <td>${badge(p.status)}</td>
      <td>${p.ds_actual_rate > 0 ? fmtRate(p.ds_actual_rate) : '—'}</td>
      <td>${p.us_actual_rate > 0 ? fmtRate(p.us_actual_rate) : '—'}</td>
      <td class="${snrClass(p.ds_snr)}">${p.ds_snr > 0 ? fmtNum(p.ds_snr,1)+' dB' : '—'}</td>
      <td class="${snrClass(p.us_snr)}">${p.us_snr > 0 ? fmtNum(p.us_snr,1)+' dB' : '—'}</td>
      <td>${p.vectoring ? `<span class="tag">${escHtml(p.vectoring)}</span>` : '—'}</td>
      <td>${p.sra ? `<span class="tag">${escHtml(p.sra)}</span>` : '—'}</td>
    </tr>`;
  });
  if (ports.length > 100) {
    html += `<tr><td colspan="9" class="no-data" style="color:var(--muted)">
      … ${ports.length - 100} weitere Ports — <span style="color:var(--magenta);cursor:pointer" onclick="switchTab('${dev.id}')">vollständige Liste im MSAN-Tab</span>
    </td></tr>`;
  }
  html += '</table></div></div>';
  return html;
}

function pill(val, lbl, colorVar) {
  const style = colorVar ? `style="color:var(${colorVar})"` : '';
  const cls   = (colorVar === '--red') ? 'pill warn' : 'pill';
  return `<div class="${cls}"><div class="val" ${style}>${val}</div><div class="lbl">${lbl}</div></div>`;
}

function deviceCard(d) {
  const ok      = d.status === 'ok';
  const dotClr  = ok ? 'var(--green)' : 'var(--red)';
  const s       = (d.data && d.data.stats) || {};
  const lastPoll = d.last_poll ? new Date(d.last_poll).toLocaleTimeString('de-DE') : '—';

  let metrics = '';
  if (d.type === 'olt') {
    metrics = `
      ${dm(s.total_onts||0,  'Total ONTs')}
      ${dm(s.online_onts||0, 'Online','--green')}
      ${dm(s.offline_onts||0,'Offline',s.offline_onts>0?'--red':null)}
      ${dm(s.pending_onts||0,'Pending',s.pending_onts>0?'--yellow':null)}
    `;
  } else {
    metrics = `
      ${dm(s.total_ports||0,      'Total Ports')}
      ${dm(s.activated_ports||0,  'Activated','--green')}
      ${dm((s.deactivated_ports||0)+(s.retrain_ports||0),'Problems',
          ((s.deactivated_ports||0)+(s.retrain_ports||0))>0?'--red':null)}
      ${dm(s.active_alarms||0,    'Alarms',s.active_alarms>0?'--red':null)}
    `;
  }

  return `<div class="dcard" onclick="switchTab('${d.id}')" style="cursor:pointer">
    <div class="dcard-header">
      <div class="dcard-status" style="background:${dotClr}"></div>
      <div>
        <div class="dcard-name">${escHtml(d.name)}</div>
        <div class="dcard-ip">${escHtml(d.host)}</div>
      </div>
      <div class="dcard-model">${escHtml(d.model)}</div>
    </div>
    <div class="dcard-metrics">${metrics}</div>
    ${d.error ? `<div style="margin-top:.5rem;font-size:.65rem;color:var(--red)">&#9888; ${escHtml(d.error)}</div>` : ''}
    <div class="dcard-footer">Letzter Poll: ${lastPoll} &nbsp;&#183;&nbsp; ${escHtml(d.location||'')}</div>
  </div>`;
}

function dm(val, lbl, colorVar) {
  const style = colorVar ? `style="color:var(${colorVar})"` : '';
  return `<div class="dm"><div class="dv" ${style}>${val}</div><div class="dl">${lbl}</div></div>`;
}

function renderSearchResults() {
  const q = SEARCH.trim().toLowerCase();
  const el = document.getElementById('searchResults');
  if (!q || !D) { el.innerHTML = ''; return; }

  const hits = [];
  (D.devices || []).forEach(dev => {
    if (!dev.data) return;
    if (dev.type === 'olt') {
      (dev.data.onts || []).forEach(o => {
        if ((o.sn||'').toLowerCase().includes(q) ||
            (o.vendor||'').toLowerCase().includes(q) ||
            (o.model||'').toLowerCase().includes(q) ||
            (o.fsp||'').includes(q)) {
          hits.push({dev: dev.name, fsp: o.fsp, sn: o.sn,
            label: `${o.sn} | ${o.model||o.vendor} | ${o.fsp}`,
            status: o.status});
        }
      });
    } else {
      (dev.data.ports || []).forEach(p => {
        if ((p.fsp||'').includes(q) ||
            (p.cpe_vendor||'').toLowerCase().includes(q) ||
            (p.profile||'').toLowerCase().includes(q)) {
          hits.push({dev: dev.name, fsp: p.fsp, sn: p.fsp,
            label: `Port ${p.fsp} | ${p.profile||'—'} | ${p.status}`, status: p.status});
        }
      });
    }
  });

  if (hits.length === 0) { el.innerHTML = `Keine Treffer für „${escHtml(SEARCH)}"`; return; }
  el.innerHTML = `${hits.length} Treffer: ` + hits.slice(0,8).map(h =>
    `<span class="tag">${escHtml(h.dev)}: ${escHtml(h.label)}</span>`
  ).join(' ') + (hits.length > 8 ? ` + ${hits.length-8} weitere` : '');
}

// ── OLT ───────────────────────────────────────────────────────────────────────
function renderOLT(dev) {
  const sub = STAB[dev.id] || 'chassis';
  const subs = ['chassis','onts','pending','optics','vlans','alarms'];
  const labels = ['Chassis','ONTs','Pending','Optik','VLANs','Alarme'];
  const data = dev.data || {};
  const s = data.stats || {};

  let stabs = '<div class="subtabs">';
  subs.forEach((id,i) => {
    const cls = (sub === id) ? 'stab active' : 'stab';
    let lbl = labels[i];
    if (id === 'pending' && s.pending_onts > 0) lbl += ` (${s.pending_onts})`;
    if (id === 'alarms'  && s.active_alarms > 0) lbl += ` (${s.active_alarms})`;
    stabs += `<div class="${cls}" onclick="switchStab('${dev.id}','${id}')">${lbl}</div>`;
  });
  stabs += '</div>';

  let body = '';
  if (sub === 'chassis') body = oltChassis(dev, data);
  if (sub === 'onts')    body = oltOnts(dev, data);
  if (sub === 'pending') body = oltPending(dev, data);
  if (sub === 'optics')  body = oltOptics(dev, data);
  if (sub === 'vlans')   body = oltVlans(dev, data);
  if (sub === 'alarms')  body = alarmTable(data.alarms || []);

  return `<div>${stabs}<div class="page">${body}</div></div>`;
}

function oltChassis(dev, data) {
  const boards = data.boards || [];
  const onts   = data.onts   || [];
  const MAX    = 21;

  // Build slot map
  const slotMap = {};
  boards.forEach(b => slotMap[b.slot] = b);

  // Count ONTs per port per slot
  const portCounts = {};
  onts.forEach(o => {
    const key = `${o.slot}/${o.port}`;
    if (!portCounts[key]) portCounts[key] = {on:0,off:0};
    if (o.status === 'online') portCounts[key].on++;
    else portCounts[key].off++;
  });

  let html = '<div class="section"><div class="section-hdr">Chassis: ' + escHtml(dev.model) + ' (Slots 0–20)</div>';
  html += '<div class="chassis" style="overflow-x:auto">';
  html += '<div class="chassis-grid" style="grid-template-columns:repeat(7,minmax(90px,1fr))">';

  for (let s = 0; s < MAX; s++) {
    const b = slotMap[s];
    if (!b) {
      html += `<div class="slot-card empty"><div class="slot-num">${s}</div><div style="font-size:.62rem;color:var(--border2);margin-top:.2rem">EMPTY</div></div>`;
      continue;
    }
    const typeClass = b.type ? `slot-type-${b.type}` : '';
    const onCount   = onts.filter(o => o.slot === s && o.status === 'online').length;
    const offCount  = onts.filter(o => o.slot === s && o.status !== 'online').length;

    let dots = '';
    if (b.type === 'gpon' || b.type === 'xgspon') {
      for (let p = 0; p < b.port_count; p++) {
        const pc = portCounts[`${s}/${p}`] || {on:0,off:0};
        const cls = pc.on > 0 ? 'dot dot-on' : (pc.off > 0 ? 'dot dot-off' : 'dot dot-idle');
        dots += `<div class="${cls}" title="Port ${p}: ${pc.on} online, ${pc.off} offline"></div>`;
      }
    }

    const statusBadge = b.type === 'control' ? badge(b.status) : '';
    html += `<div class="slot-card ${typeClass}" onclick="showSlot('${dev.id}',${s})">
      <div>
        <div class="slot-num">Slot ${s}</div>
        <div class="slot-name">${escHtml(b.name)}</div>
        <div class="slot-pc">${b.type !== 'control' && b.type !== 'power' ? `${b.port_count} Ports` : b.status}</div>
      </div>
      ${onCount > 0 || offCount > 0 ? `<div class="slot-pc">${onCount} on / ${offCount} off</div>` : ''}
      <div class="slot-dots">${dots}</div>
    </div>`;
  }

  html += '</div></div></div>';
  return html;
}

function oltOnts(dev, data) {
  const onts = data.onts || [];
  const filt = (LINE_FILTER[dev.id + '_onts'] || '').toLowerCase();

  const filtered = onts.filter(o =>
    !filt ||
    o.status === filt ||
    (o.sn||'').toLowerCase().includes(filt) ||
    (o.vendor||'').toLowerCase().includes(filt) ||
    (o.model||'').toLowerCase().includes(filt)
  );

  let html = '<div class="section">';
  html += `<div class="filter-bar">
    <input type="text" placeholder="Filter: SN, Vendor, Modell, Status…" value="${escHtml(filt)}"
      oninput="LINE_FILTER['${dev.id}_onts']=this.value;switchStab('${dev.id}','onts')">
    <span style="font-size:.7rem;color:var(--muted);margin-left:.3rem">${filtered.length} / ${onts.length} ONTs</span>
  </div>`;
  html += '<div class="tbl-wrap"><table>';
  html += `<tr><th>SN</th><th>Vendor</th><th>Modell</th><th>FSP</th>
    <th>Status</th><th>Run</th><th>Config</th><th>Match</th><th>Line/Srv Profile</th><th>FW</th><th>Rx (dBm)</th><th>Tx (dBm)</th><th>Distanz</th><th>Uptime</th><th></th></tr>`;

  if (!filtered.length) {
    html += '<tr><td colspan="15" class="no-data">Keine ONTs</td></tr>';
  } else {
    filtered.slice(0, 500).forEach(o => {
      html += `<tr>
        <td style="font-weight:700;letter-spacing:.03em">${escHtml(o.sn)}</td>
        <td>${escHtml(o.vendor)}</td>
        <td>${escHtml(o.model||'—')}</td>
        <td><span class="tag">${escHtml(o.fsp)}</span></td>
        <td>${badge(o.status)}</td>
        <td>${o.run_state ? `<span class="tag">${escHtml(o.run_state)}</span>` : '—'}</td>
        <td>${o.config_state || '—'}</td>
        <td>${o.match_state || '—'}</td>
        <td style="font-size:.75em">${escHtml((o.line_profile||'—') + ' / ' + (o.service_profile||'—'))}</td>
        <td>${escHtml(o.firmware || '—')}</td>
        <td>${fmtPower(o.rx_power)}</td>
        <td>${o.tx_power != null ? fmtNum(o.tx_power,2) : '—'}</td>
        <td>${o.distance_m != null ? o.distance_m + ' m' : '—'}</td>
        <td>${fmtUptime(o.uptime_s)}</td>
        <td><button class="btn-ph2" title="Coming in Phase 2" disabled>Deprovision</button></td>
      </tr>`;
    });
  }

  html += '</table></div></div>';
  return html;
}

function oltPending(dev, data) {
  const pend = data.autofind || [];
  let html = '<div class="section">';
  html += '<div class="section-hdr">Pending / Autofind ONTs</div>';
  html += '<div class="tbl-wrap"><table>';
  html += '<tr><th>SN</th><th>Vendor</th><th>Modell</th><th>FSP</th><th>Gefunden</th><th></th></tr>';
  if (!pend.length) {
    html += '<tr><td colspan="6" class="no-data">Keine Pending ONTs &#10003;</td></tr>';
  } else {
    pend.forEach(p => {
      html += `<tr>
        <td style="font-weight:700">${escHtml(p.sn)}</td>
        <td>${escHtml(p.vendor||'—')}</td>
        <td>${escHtml(p.model||'—')}</td>
        <td><span class="tag">${escHtml(p.fsp)}</span></td>
        <td style="color:var(--muted);font-size:.8em">${escHtml(p.found_at||'—')}</td>
        <td><button class="btn-ph2" title="ONT aufnehmen — Coming in Phase 2" disabled>Aufnehmen</button></td>
      </tr>`;
    });
  }
  html += '</table></div></div>';
  return html;
}

function oltOptics(dev, data) {
  const onts = (data.onts || []).filter(o => o.rx_power != null);
  const sorted = [...onts].sort((a,b) => (a.rx_power||0) - (b.rx_power||0));
  const thr = (data.thresholds || {}).optical_rx_power || {};

  let html = '<div class="section">';
  html += '<div class="section-hdr">Optische Pegel — Rx Power (schlechteste zuerst)</div>';
  html += '<div class="tbl-wrap"><table>';
  html += '<tr><th>SN</th><th>FSP</th><th>Status</th><th>Rx Power (dBm)</th><th>Tx Power (dBm)</th></tr>';

  if (!sorted.length) {
    html += '<tr><td colspan="5" class="no-data">Keine Optik-Daten</td></tr>';
  } else {
    sorted.forEach(o => {
      html += `<tr>
        <td style="font-weight:700">${escHtml(o.sn)}</td>
        <td><span class="tag">${escHtml(o.fsp)}</span></td>
        <td>${badge(o.status)}</td>
        <td>${fmtPower(o.rx_power)}</td>
        <td>${o.tx_power != null ? fmtNum(o.tx_power,2) : '—'}</td>
      </tr>`;
    });
  }

  html += '</table></div></div>';
  return html;
}

function oltVlans(dev, data) {
  const sps = (data.service_ports || []).slice().sort((a,b) => a.vlan_id - b.vlan_id);
  // Build ONT SN lookup: fsp+ont_id → sn
  const ontMap = {};
  (data.onts || []).forEach(o => { ontMap[`${o.fsp}/${o.ont_id}`] = o.sn; });

  let html = '<div class="section">';
  html += '<div class="section-hdr">Service Ports / VLAN-Konfiguration</div>';
  html += `<div style="color:var(--muted);font-size:.8em;margin-bottom:.75rem">${sps.length} Service Ports konfiguriert</div>`;
  html += '<div class="tbl-wrap"><table>';
  html += '<tr><th>Idx</th><th>VLAN</th><th>Port (FSP)</th><th>ONT ID</th><th>ONT SN</th><th>Typ</th><th>Status</th></tr>';
  if (!sps.length) {
    html += '<tr><td colspan="7" class="no-data">Keine Service Ports</td></tr>';
  } else {
    sps.forEach(sp => {
      const snKey = `${sp.fsp}/${sp.ont_id}`;
      const sn = ontMap[snKey] || '—';
      const stCls = sp.state === 'up' ? 'q-good' : 'q-bad';
      html += `<tr>
        <td style="color:var(--muted)">${sp.index}</td>
        <td style="font-weight:700"><span class="tag">${sp.vlan_id}</span></td>
        <td><span class="tag">${escHtml(sp.fsp)}</span></td>
        <td>${sp.ont_id}</td>
        <td style="font-size:.8em">${escHtml(sn)}</td>
        <td style="color:var(--muted)">${escHtml(sp.port_type)}</td>
        <td><span class="${stCls}">${escHtml(sp.state)}</span></td>
      </tr>`;
    });
  }
  html += '</table></div></div>';
  return html;
}

// ── MSAN ──────────────────────────────────────────────────────────────────────
function renderMSAN(dev) {
  const sub = STAB[dev.id] || 'chassis';
  const subs   = ['chassis','lines','quality','alarms'];
  const labels = ['Chassis','DSL Lines','Line Quality','Alarme'];
  const data = dev.data || {};
  const s    = data.stats || {};

  let stabs = '<div class="subtabs">';
  subs.forEach((id,i) => {
    const cls = (sub === id) ? 'stab active' : 'stab';
    let lbl = labels[i];
    if (id === 'alarms' && s.active_alarms > 0) lbl += ` (${s.active_alarms})`;
    stabs += `<div class="${cls}" onclick="switchStab('${dev.id}','${id}')">${lbl}</div>`;
  });
  stabs += '</div>';

  let body = '';
  if (sub === 'chassis') body = msanChassis(dev, data);
  if (sub === 'lines')   body = msanLines(dev, data);
  if (sub === 'quality') body = msanQuality(dev, data);
  if (sub === 'alarms')  body = alarmTable(data.alarms || []);

  return `<div>${stabs}<div class="page">${body}</div></div>`;
}

function msanChassis(dev, data) {
  const boards = data.boards || [];
  const ports  = data.ports  || [];
  const MAX    = 14;
  const slotMap = {};
  boards.forEach(b => slotMap[b.slot] = b);

  let html = '<div class="section"><div class="section-hdr">Chassis: ' + escHtml(dev.model) + ' (Slots 0–13)</div>';
  html += '<div class="chassis"><div class="chassis-grid" style="grid-template-columns:repeat(7,minmax(90px,1fr))">';

  for (let s = 0; s < MAX; s++) {
    const b = slotMap[s];
    if (!b) {
      html += `<div class="slot-card empty"><div class="slot-num">${s}</div><div style="font-size:.62rem;color:var(--border2);margin-top:.2rem">EMPTY</div></div>`;
      continue;
    }
    const typeClass = b.type ? `slot-type-${b.type}` : '';
    const sPort = ports.filter(p => p.slot === s);
    const onCnt = sPort.filter(p => p.status === 'activated').length;
    const rtCnt = sPort.filter(p => p.status === 'retrain').length;
    const offCnt= sPort.filter(p => p.status === 'deactivated').length;

    let dots = '';
    if (b.type === 'vdsl' || b.type === 'adsl') {
      const sample = sPort.slice(0, 32);
      sample.forEach(p => {
        const cls = p.status === 'activated' ? 'dot dot-on'
                  : p.status === 'retrain'   ? 'dot dot-re'
                  : p.status === 'deactivated' ? 'dot dot-off'
                  : 'dot dot-idle';
        dots += `<div class="${cls}" title="${p.fsp}: ${p.status}"></div>`;
      });
    }

    html += `<div class="slot-card ${typeClass}" onclick="showSlotMSAN('${dev.id}',${s})">
      <div>
        <div class="slot-num">Slot ${s}</div>
        <div class="slot-name">${escHtml(b.name)}</div>
        <div class="slot-pc">${b.port_count > 0 ? b.port_count + ' Ports' : b.status}</div>
      </div>
      ${onCnt + offCnt + rtCnt > 0 ? `<div class="slot-pc">${onCnt} act / ${rtCnt} rt / ${offCnt} off</div>` : ''}
      <div class="slot-dots">${dots}</div>
    </div>`;
  }

  html += '</div></div></div>';
  return html;
}

function msanLines(dev, data) {
  const ports = data.ports || [];
  const filt  = LINE_FILTER[dev.id + '_lines'] || 'all';
  const filtered = filt === 'all' ? ports : ports.filter(p => p.status === filt);

  let html = '<div class="section">';
  html += `<div class="filter-bar">
    <select onchange="LINE_FILTER['${dev.id}_lines']=this.value;switchStab('${dev.id}','lines')">
      <option value="all" ${filt==='all'?'selected':''}>Alle Status</option>
      <option value="activated"   ${filt==='activated'?'selected':''}>Activated</option>
      <option value="deactivated" ${filt==='deactivated'?'selected':''}>Deactivated</option>
      <option value="retrain"     ${filt==='retrain'?'selected':''}>Retrain</option>
      <option value="idle"        ${filt==='idle'?'selected':''}>Idle</option>
    </select>
    <span style="font-size:.7rem;color:var(--muted);margin-left:.3rem">${filtered.length} Ports</span>
  </div>`;
  html += '<div class="tbl-wrap"><table>';
  html += `<tr><th>Port</th><th>Typ</th><th>Status</th>
    <th title="Spec Profile">Spec</th><th title="Downstream Rate Profile">DDR</th><th title="Upstream Rate Profile">UDR</th>
    <th>DS Rate</th><th>US Rate</th><th>DS SNR</th><th>US SNR</th><th>Vect</th><th>SRA</th><th>Bitswap</th><th>FW</th></tr>`;

  if (!filtered.length) {
    html += '<tr><td colspan="14" class="no-data">Keine Ports</td></tr>';
  } else {
    filtered.slice(0,500).forEach(p => {
      const prof = v => v != null ? `<span class="tag" style="font-size:.7em">${v}</span>` : '<span style="color:var(--muted)">—</span>';
      html += `<tr>
        <td><span class="tag">${escHtml(p.fsp)}</span></td>
        <td><span class="b-${p.board_type||''}">${(p.board_type||'').toUpperCase()}</span></td>
        <td>${badge(p.status)}</td>
        <td>${prof(p.spec_prof)}</td>
        <td>${prof(p.ddr_prof)}</td>
        <td>${prof(p.udr_prof)}</td>
        <td>${p.ds_actual_rate > 0 ? fmtRate(p.ds_actual_rate) : '<span style="color:var(--muted)">—</span>'}</td>
        <td>${p.us_actual_rate > 0 ? fmtRate(p.us_actual_rate) : '<span style="color:var(--muted)">—</span>'}</td>
        <td>${fmtSNR(p.ds_snr)}</td>
        <td>${fmtSNR(p.us_snr)}</td>
        <td>${p.vectoring ? `<span class="tag">${escHtml(p.vectoring)}</span>` : '<span style="color:var(--muted)">—</span>'}</td>
        <td>${p.sra ? `<span class="tag">${escHtml(p.sra)}</span>` : '<span style="color:var(--muted)">—</span>'}</td>
        <td>${p.bitswap ? `<span class="tag">${escHtml(p.bitswap)}</span>` : '<span style="color:var(--muted)">—</span>'}</td>
        <td>${p.cpe_firmware ? `<span class="tag">${escHtml(p.cpe_firmware)}</span>` : '<span style="color:var(--muted)">—</span>'}</td>
      </tr>`;
    });
  }
  html += '</table></div></div>';
  return html;
}

function msanQuality(dev, data) {
  const ports = (data.ports || []).filter(p => p.status === 'activated' && p.ds_snr > 0);
  const sorted = [...ports].sort((a,b) => (a.ds_snr||99) - (b.ds_snr||99));

  let html = '<div class="section">';
  html += '<div class="section-hdr">Line Quality — schlechteste SNR zuerst</div>';
  html += '<div class="tbl-wrap"><table>';
  html += `<tr><th>Port</th><th>Typ</th><th>Profil</th>
    <th>DS Rate</th><th>DS SNR</th><th>US SNR</th>
    <th>DS Dämpf.</th><th>DS CRC</th><th>US CRC</th><th>ES 15m</th><th>SES 15m</th><th>UAS 15m</th></tr>`;

  if (!sorted.length) {
    html += '<tr><td colspan="12" class="no-data">Keine Daten</td></tr>';
  } else {
    sorted.slice(0,200).forEach(p => {
      const dsCrc = p.ds_crc || 0;
      html += `<tr>
        <td><span class="tag">${escHtml(p.fsp)}</span></td>
        <td><span class="b-${p.board_type||''}">${(p.board_type||'').toUpperCase()}</span></td>
        <td>${p.profile ? `<span class="tag">${escHtml(p.profile)}</span>` : '—'}</td>
        <td>${fmtRate(p.ds_actual_rate)}</td>
        <td class="${snrClass(p.ds_snr)}">${fmtNum(p.ds_snr,1)} dB</td>
        <td class="${snrClass(p.us_snr)}">${fmtNum(p.us_snr,1)} dB</td>
        <td>${p.ds_attenuation != null ? fmtNum(p.ds_attenuation,1) + ' dB' : '—'}</td>
        <td class="${crcClass(dsCrc)}">${dsCrc}</td>
        <td class="${crcClass(p.us_crc||0)}">${p.us_crc||0}</td>
        <td>${p.es_15m != null ? p.es_15m : '—'}</td>
        <td>${p.ses_15m != null ? p.ses_15m : '—'}</td>
        <td>${p.uas_15m != null ? p.uas_15m : '—'}</td>
      </tr>`;
    });
  }
  html += '</table></div></div>';
  return html;
}

// ── Alarms ────────────────────────────────────────────────────────────────────
function alarmTable(alarms) {
  let html = '<div class="section">';
  html += '<div class="section-hdr">Aktive Alarme</div>';
  html += '<div class="tbl-wrap"><table>';
  html += '<tr><th>Severity</th><th>Alarm</th><th>Objekt</th></tr>';
  if (!alarms.length) {
    html += '<tr><td colspan="3" class="no-data">Keine aktiven Alarme &#10003;</td></tr>';
  } else {
    alarms.forEach(a => {
      html += `<tr>
        <td>${badge(a.severity,'b-'+a.severity)}</td>
        <td style="font-weight:600">${escHtml(a.name)}</td>
        <td><span class="tag">${escHtml(a.object)}</span></td>
      </tr>`;
    });
  }
  html += '</table></div></div>';
  return html;
}

// ── Modal (slot drill-down) ───────────────────────────────────────────────────
function showSlot(devId, slot) {
  const dev   = (D.devices||[]).find(d => d.id === devId);
  if (!dev) return;
  const data  = dev.data || {};
  const board = (data.boards||[]).find(b => b.slot === slot);
  if (!board || !['gpon','xgspon'].includes(board.type)) return;

  const onts = (data.onts||[]).filter(o => o.slot === slot);
  const ports = board.port_count;

  let portHtml = `<div class="port-grid" style="grid-template-columns:repeat(auto-fill,minmax(160px,1fr))">`;
  for (let p = 0; p < ports; p++) {
    const portOnts = onts.filter(o => o.port === p);
    const online   = portOnts.filter(o => o.status === 'online').length;
    const offline  = portOnts.filter(o => o.status !== 'online').length;
    const dotCls   = online > 0 ? 'dot-on' : (offline > 0 ? 'dot-off' : 'dot-idle');
    portHtml += `<div class="port-card">
      <div class="port-num"><span class="dot ${dotCls}" style="display:inline-block;margin-right:4px"></span>Port ${p}</div>
      <div class="port-onts">${online} online / ${offline} offline (${portOnts.length} total)</div>
    </div>`;
  }
  portHtml += '</div>';

  let ontHtml = '';
  if (onts.length) {
    ontHtml = '<table style="width:100%;font-size:.72rem;border-collapse:collapse">' +
      '<tr><th style="text-align:left;padding:.3rem .5rem;border-bottom:1px solid var(--border)">SN</th>' +
      '<th style="text-align:left;padding:.3rem .5rem;border-bottom:1px solid var(--border)">Port</th>' +
      '<th style="text-align:left;padding:.3rem .5rem;border-bottom:1px solid var(--border)">Status</th>' +
      '<th style="text-align:left;padding:.3rem .5rem;border-bottom:1px solid var(--border)">Rx (dBm)</th>' +
      '<th style="text-align:left;padding:.3rem .5rem;border-bottom:1px solid var(--border)">Uptime</th></tr>';
    onts.slice(0,50).forEach(o => {
      ontHtml += `<tr>
        <td style="padding:.3rem .5rem;border-bottom:1px solid var(--border);font-weight:700">${escHtml(o.sn)}</td>
        <td style="padding:.3rem .5rem;border-bottom:1px solid var(--border)">${o.port}</td>
        <td style="padding:.3rem .5rem;border-bottom:1px solid var(--border)">${badge(o.status)}</td>
        <td style="padding:.3rem .5rem;border-bottom:1px solid var(--border)">${fmtPower(o.rx_power)}</td>
        <td style="padding:.3rem .5rem;border-bottom:1px solid var(--border)">${fmtUptime(o.uptime_s)}</td>
      </tr>`;
    });
    ontHtml += '</table>';
  }

  document.getElementById('modalTitle').textContent = `Slot ${slot} — ${board.name} (${board.type.toUpperCase()})`;
  document.getElementById('modalBody').innerHTML = portHtml + (onts.length ? '<div style="margin-top:.75rem">'+ontHtml+'</div>' : '');
  document.getElementById('overlay').classList.add('open');
}

function showSlotMSAN(devId, slot) {
  const dev   = (D.devices||[]).find(d => d.id === devId);
  if (!dev) return;
  const data  = dev.data || {};
  const board = (data.boards||[]).find(b => b.slot === slot);
  if (!board || !['vdsl','adsl'].includes(board.type)) return;

  const ports = (data.ports||[]).filter(p => p.slot === slot);

  let html = `<div class="tbl-wrap"><table>
    <tr><th>Port</th><th>Status</th><th>Profil</th><th>DS Rate</th><th>US Rate</th><th>DS SNR</th></tr>`;
  ports.forEach(p => {
    html += `<tr>
      <td><span class="tag">${escHtml(p.fsp)}</span></td>
      <td>${badge(p.status)}</td>
      <td>${p.profile||'—'}</td>
      <td>${p.ds_actual_rate > 0 ? fmtRate(p.ds_actual_rate) : '—'}</td>
      <td>${p.us_actual_rate > 0 ? fmtRate(p.us_actual_rate) : '—'}</td>
      <td class="${snrClass(p.ds_snr)}">${p.ds_snr > 0 ? fmtNum(p.ds_snr,1)+' dB' : '—'}</td>
    </tr>`;
  });
  html += '</table></div>';

  document.getElementById('modalTitle').textContent = `Slot ${slot} — ${board.name} (${board.type.toUpperCase()})`;
  document.getElementById('modalBody').innerHTML = html;
  document.getElementById('overlay').classList.add('open');
}

function closeModal() {
  document.getElementById('overlay').classList.remove('open');
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function badge(status, cls) {
  if (!status) return '—';
  const c = cls || ('b-' + status.toLowerCase().replace(/[^a-z_]/g,'_'));
  return `<span class="badge ${c}">${escHtml(status)}</span>`;
}

function fmtPower(dbm) {
  if (dbm == null) return '<span class="pwr-na">—</span>';
  const cls = dbm >= -15 ? 'pwr-good' : dbm >= -25 ? 'pwr-warn' : 'pwr-bad';
  return `<span class="${cls}">${fmtNum(dbm,2)}</span>`;
}

function fmtRate(mbps) {
  if (!mbps || mbps <= 0) return '—';
  if (mbps >= 1000) return (mbps/1000).toFixed(2) + ' Gbps';
  return mbps.toFixed(1) + ' Mbps';
}

function fmtUptime(secs) {
  if (!secs || secs <= 0) return '—';
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function fmtSec(s) {
  const m = Math.floor(s/60), r = s%60;
  return m > 0 ? `${m}m ${r}s` : `${r}s`;
}

function fmtNum(v, dec) {
  if (v == null) return '—';
  return Number(v).toFixed(dec);
}

function fmtSNR(db) {
  if (!db || db <= 0) return '<span class="q-na">—</span>';
  const cls = db >= 10 ? 'q-good' : db >= 6 ? 'q-warn' : 'q-bad';
  return `<span class="${cls}">${fmtNum(db,1)} dB</span>`;
}

function snrClass(db) {
  if (!db || db <= 0) return 'q-na';
  return db >= 10 ? 'q-good' : db >= 6 ? 'q-warn' : 'q-bad';
}

function crcClass(n) {
  return n === 0 ? 'q-good' : n <= 50 ? 'q-warn' : 'q-bad';
}

function escHtml(s) {
  if (s == null) return '';
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function parseUtcIso(s) {
  if (!s) return new Date();
  const hasZone = /[zZ]|[+-]\\d\\d:\\d\\d$/.test(s);
  return new Date(hasZone ? s : s + 'Z');
}

// Auto-refresh from server config
if (window._refreshTimer) clearInterval(window._refreshTimer);
window._refreshTimer = setInterval(fetchData, 300000); // fallback 5min
</script>
</body>
</html>"""


# ==============================================================================
# SECTION: FLASK APPLICATION
# ==============================================================================

def create_app(cfg: ConfigLoader, collector: "DeviceCollector") -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)

    @app.route("/test")
    def test_page():
        import re
        # Extract just the JS from the main template
        m = re.search(r'<script>(.*?)</script>', HTML_TEMPLATE, re.DOTALL)
        js_len = len(m.group(1)) if m else 0
        html = ('<!DOCTYPE html><html><head><meta charset="UTF-8"><title>JS Diag</title></head>'
                '<body><pre id="log">Step 1: HTML loaded\n</pre>'
                '<script>\n'
                'var L=document.getElementById("log");\n'
                'function log(s){L.textContent+=s+"\\n";}\n'
                'log("Step 2: script started, JS_LEN=' + str(js_len) + '");\n'
                'try{"use strict";}catch(e){log("strict error: "+e);}\n'
                'log("Step 3: strict ok");\n'
                'try{fetch("/api/data").then(function(r){return r.json();}).then(function(d){log("Step 4: fetch OK, devices="+d.devices.length);}).catch(function(e){log("Step 4 FAIL: "+e);});}catch(e){log("fetch threw: "+e);}\n'
                'log("Step 5: fetch called");\n'
                '</script></body></html>')
        return Response(html, mimetype="text/html")

    @app.route("/")
    def index():
        resp = Response(HTML_TEMPLATE, mimetype="text/html")
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        resp.headers["Pragma"] = "no-cache"
        return resp

    @app.route("/api/data")
    def api_data():
        def _iso_utc(dt: datetime) -> str:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

        raw  = collector.get_data()
        now  = datetime.now(timezone.utc)
        devs = []
        for dev_cfg in cfg.devices:
            did = dev_cfg["id"]
            devs.append(raw.get(did, {
                "id":       did,
                "name":     dev_cfg.get("name", did),
                "type":     dev_cfg["type"],
                "model":    dev_cfg.get("model", ""),
                "host":     dev_cfg.get("host", ""),
                "location": dev_cfg.get("location", ""),
                "status":   "pending",
                "last_poll": None,
                "error":    None,
                "data":     {},
            }))
        for d in devs:
            if d.get("last_poll"):
                try:
                    d["last_poll"] = _iso_utc(datetime.fromisoformat(str(d["last_poll"]).replace("Z", "+00:00")))
                except Exception:
                    pass
        return jsonify({
            "timestamp":        _iso_utc(now),
            "next_poll":        _iso_utc(collector.next_poll),
            "polling_interval": cfg.polling_interval,
            "demo_mode":        cfg.demo_mode,
            "thresholds":       cfg.thresholds,
            "devices":          devs,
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

    # ── Phase 2 API stubs ─────────────────────────────────────────────────────

    @app.route("/api/device/<device_id>/provision", methods=["POST"])
    def api_provision(device_id: str):
        """Phase 2: Provision a pending CPE."""
        return jsonify({"error": "Not yet implemented — Phase 2"}), 501

    @app.route("/api/device/<device_id>/deprovision", methods=["POST"])
    def api_deprovision(device_id: str):
        """Phase 2: Remove a CPE from configuration."""
        return jsonify({"error": "Not yet implemented — Phase 2"}), 501

    @app.route("/api/device/<device_id>/reset-port", methods=["POST"])
    def api_reset_port(device_id: str):
        """Phase 2: Reset an ONT or xDSL port."""
        return jsonify({"error": "Not yet implemented — Phase 2"}), 501

    return app


# ==============================================================================
# SECTION: LOGGING SETUP
# ==============================================================================

def setup_logging(cfg: ConfigLoader) -> None:
    """Configure rotating file + console logging from config."""
    level_name = (cfg.get("logging", "level") or "INFO").upper()
    level      = getattr(logging, level_name, logging.INFO)
    handlers: List[logging.Handler] = [logging.StreamHandler()]

    log_file = cfg.get("logging", "file") or ""
    if log_file:
        max_bytes = int(cfg.get("logging", "max_size_mb") or 50) * 1024 * 1024
        backup    = int(cfg.get("logging", "backup_count") or 3)
        handlers.append(logging.handlers.RotatingFileHandler(
            log_file, maxBytes=max_bytes, backupCount=backup,
        ))

    logging.basicConfig(
        level=level,
        handlers=handlers,
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


# ==============================================================================
# SECTION: MAIN ENTRY POINT
# ==============================================================================

def main() -> None:
    parser = argparse.ArgumentParser(description=f"Huawei Lab Dashboard v{VERSION}")
    parser.add_argument("--config", default=DEFAULT_CONFIG_FILE,
                        help="Path to config.yaml")
    args = parser.parse_args()

    cfg = ConfigLoader(args.config)
    setup_logging(cfg)
    log = logging.getLogger("main")

    log.info(f"Huawei Lab Dashboard v{VERSION}")
    log.info(f"Config: {args.config} | Demo mode: {cfg.demo_mode}")
    log.info(f"Devices: {[d['id'] for d in cfg.devices]}")

    demo_gen  = DemoDataGenerator(cfg)
    audit_log = AuditLog(
        path=cfg.get("provisioning", "audit_log", "file") or "audit.log",
        enabled=bool(cfg.get("provisioning", "audit_log", "enabled") or True),
    )

    collector = DeviceCollector(cfg, demo_gen)
    collector.start()

    app = create_ui_app(cfg, collector, HTML_TEMPLATE)

    log.info(f"Web server: http://{cfg.web_host}:{cfg.web_port}")
    app.run(
        host=cfg.web_host,
        port=cfg.web_port,
        debug=bool(cfg.get("web", "debug") or False),
        use_reloader=False,
    )


if __name__ == "__main__":
    main()
