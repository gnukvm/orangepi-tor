#!/usr/bin/env python3
"""Deploy a Tor-only Wi-Fi gateway on an Orange Pi 4 Pro.

The script is intended to run locally on the Orange Pi (Debian 12 / arm64).
It is idempotent: managed files are written atomically, managed blocks are
replaced by markers, and services are restarted only when their configuration
changed or they are not running.

Modes:
  --check     preflight only; never modifies the system
  --dry-run   print the planned changes; never modifies the system
  --verify    verify a deployed gateway and print a manual client checklist

Bridge lines are secrets.  They are never printed: dry-run and diagnostic
output redact Bridge directives, URLs, and fingerprints.
"""

import argparse
import grp
import hashlib
import ipaddress
import json
import os
import platform
import pwd
import re
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

# sudo may use a restricted PATH that omits /usr/sbin.  Make sure all tools
# used by the script are found regardless of how it was invoked.
os.environ["PATH"] = (
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:"
    + os.environ.get("PATH", "")
)


def _detect_uplink_iface() -> str:
    """Return the interface carrying the IPv4 default route."""
    try:
        cp = subprocess.run(
            ["ip", "-4", "route", "show", "default"],
            text=True,
            capture_output=True,
            timeout=5,
        )
        match = re.search(r"\bdev\s+(\S+)", cp.stdout)
        if match:
            return match.group(1)
    except (OSError, subprocess.SubprocessError):
        pass

    # Fallback for minimal environments where 'ip' is not on PATH yet.
    try:
        with open("/proc/net/route", encoding="ascii") as handle:
            next(handle)
            for line in handle:
                fields = line.split()
                if len(fields) > 2 and fields[1] == "00000000":
                    return fields[0]
    except (OSError, StopIteration):
        pass
    return "eth0"


# ---------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------

SSID = "TorGateway"
WIFI_PASSWORD = "CHANGE_ME"
BAND = "2.4"
CHANNEL = 10
COUNTRY = "RU"

AP_IFACE = os.environ.get("AP_IFACE", "wlan0")
UPLINK_IFACE = os.environ.get("UPLINK_IFACE") or _detect_uplink_iface()
AP_IP = "10.42.0.1"
AP_CIDR = "10.42.0.0/24"
AP_PREFIX = 24
DHCP_START = "10.42.0.10"
DHCP_END = "10.42.0.200"
DHCP_LEASE_TIME = "12h"

SCRIPT_DIR = Path(__file__).resolve().parent
BRIDGE_FILE = SCRIPT_DIR / "bridges" / "webtunnel"
BINARY_FILE = SCRIPT_DIR / "bin" / "webtunnel-client"
BINARY_SHA256_FILE = SCRIPT_DIR / "bin" / "webtunnel-client.sha256"

HOSTAPD_CONF = Path("/etc/hostapd/hostapd.conf")
DNSMASQ_CONF = Path("/etc/dnsmasq.d/tor-gateway.conf")
NM_CONF = Path("/etc/NetworkManager/conf.d/99-tor-gateway-unmanaged.conf")
WLAN0_SERVICE = Path("/etc/systemd/system/wlan0-ip.service")
SYSCTL_CONF = Path("/etc/sysctl.d/99-tor-gateway.conf")
NFT_TABLE = Path("/etc/nftables.d/50-tor-gateway.nft")
NFTABLES_CONF = Path("/etc/nftables.conf")
TOR_DROPIN_DIR = Path("/etc/tor/torrc.d")
TOR_CONF = TOR_DROPIN_DIR / "tor-gateway.conf"
TORRC = Path("/etc/tor/torrc")
TOR_DEFAULTS = Path("/usr/share/tor/tor-service-defaults-torrc")
APPARMOR_LOCAL = Path("/etc/apparmor.d/local/system_tor")
INSTALLED_BINARY = Path("/usr/local/bin/webtunnel-client")

HOSTAPD_DROPIN = Path("/etc/systemd/system/hostapd.service.d/10-tor-gateway.conf")
DNSMASQ_DROPIN = Path("/etc/systemd/system/dnsmasq.service.d/10-tor-gateway.conf")
TOR_DROPIN = Path("/etc/systemd/system/tor@default.service.d/10-tor-gateway.conf")

TOR_USER = "debian-tor"
MANAGED_MARKER = "deploy_tor_gateway.py"
REQUIRED_PACKAGES = [
    "tor",
    "dnsmasq",
    "nftables",
    "hostapd",
    "iw",
    "rfkill",
    "apparmor",
    "chrony",
    "curl",
]
WATCHED_PORTS = {
    53: {"dnsmasq"},
    67: {"dnsmasq"},
    5353: {"tor"},
    9050: {"tor"},
    9040: {"tor"},
}
SERVICE_UNITS = [
    "wlan0-ip.service",
    "nftables.service",
    "hostapd.service",
    "dnsmasq.service",
    "tor@default.service",
]
MASKED_UNITS = [
    "wpa_supplicant.service",
    "wpa_supplicant@wlan0.service",
]
DISABLED_UNITS = [
    "wpa_supplicant.service",
    "wpa_supplicant@wlan0.service",
    "docker.service",
    "docker.socket",
    "containerd.service",
]

DRY_RUN = False
CHECK_ONLY = False
VERIFY_ONLY = False
VERBOSE = False


# ---------------------------------------------------------------------------
# Logging and errors
# ---------------------------------------------------------------------------


class DeployError(Exception):
    """Fatal deployment or verification error."""


def log(level: str, message: str) -> None:
    print(f"[{level}] {message}", flush=True)


class Results:
    def __init__(self) -> None:
        self.passed = 0
        self.warnings = 0
        self.failures = 0

    def ok(self, message: str) -> None:
        self.passed += 1
        log("PASS", message)

    def warn(self, message: str) -> None:
        self.warnings += 1
        log("WARN", message)

    def fail(self, message: str) -> None:
        self.failures += 1
        log("FAIL", message)

    def summary(self) -> int:
        log(
            "SUMMARY",
            f"PASS={self.passed} WARN={self.warnings} FAIL={self.failures}",
        )
        return 0 if self.failures == 0 else 1


def redact_text(text: str) -> str:
    """Redact bridge URLs, addresses, and fingerprints from diagnostics."""
    text = re.sub(r"https?://\S+", "<redacted-url>", text)
    text = re.sub(r"\b[0-9A-Fa-f]{40}\b", "<redacted-fingerprint>", text)
    text = re.sub(
        r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b", "<redacted-address>", text
    )
    text = re.sub(r"\[[0-9A-Fa-f:]+\]:\d{1,5}", "<redacted-address>", text)
    return text


def redact_sensitive(text: str) -> str:
    """Redact Bridge directives and Wi-Fi passwords from file previews."""
    out: List[str] = []
    for line in text.splitlines():
        if line.startswith("Bridge "):
            out.append("Bridge <redacted>")
        elif line.startswith("wpa_passphrase="):
            out.append("wpa_passphrase=<redacted>")
        else:
            out.append(redact_text(line))
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Command helpers
# ---------------------------------------------------------------------------


def run(
    cmd: Sequence[str],
    check: bool = False,
    timeout: int = 180,
    env: Optional[Dict[str, str]] = None,
    input_text: Optional[str] = None,
) -> subprocess.CompletedProcess:
    if VERBOSE:
        log("RUN", " ".join(shlex.quote(part) for part in cmd))
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    try:
        cp = subprocess.run(
            list(cmd),
            text=True,
            capture_output=True,
            timeout=timeout,
            env=full_env,
            input=input_text,
        )
    except FileNotFoundError as exc:
        raise DeployError(f"command not found: {cmd[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise DeployError(f"command timed out: {' '.join(cmd)}") from exc
    if check and cp.returncode != 0:
        detail = (cp.stderr or cp.stdout or "").strip()
        raise DeployError(
            f"command failed ({cp.returncode}): {' '.join(cmd)}"
            + (f": {redact_text(detail)}" if detail else "")
        )
    return cp


def command_path(name: str) -> Optional[str]:
    return shutil.which(name)


def read_text(path: Path, default: str = "") -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return default


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_sha256_file(path: Path) -> Optional[str]:
    if not path.exists():
        return None
    for line in read_text(path).splitlines():
        line = line.strip()
        if not line:
            continue
        token = line.split()[0]
        if re.fullmatch(r"[0-9A-Fa-f]{64}", token):
            return token.lower()
    return None


def is_root() -> bool:
    return os.geteuid() == 0


# ---------------------------------------------------------------------------
# Preflight checks
# ---------------------------------------------------------------------------


def check_root(res: Results) -> None:
    if is_root():
        res.ok("running as root")
    else:
        res.fail("must be run as root (use sudo)")


def check_os(res: Results) -> None:
    release = read_text(Path("/etc/os-release"))
    values: Dict[str, str] = {}
    for line in release.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"')
    os_id = values.get("ID", "")
    version_id = values.get("VERSION_ID", "")
    if os_id == "debian" and version_id == "12":
        res.ok(f"Debian {version_id} detected")
    else:
        res.fail(
            f"unsupported OS: ID={os_id or '?'} VERSION_ID={version_id or '?'} "
            "(Debian 12 required)"
        )

    machine = platform.machine().lower()
    if machine in ("aarch64", "arm64"):
        res.ok(f"architecture {machine}")
    else:
        res.fail(f"unsupported architecture {machine!r} (arm64 required)")

    if sys.version_info >= (3, 11):
        res.ok(f"Python {platform.python_version()}")
    elif sys.version_info >= (3, 9):
        res.warn(
            f"Python {platform.python_version()} detected; the target image ships 3.11"
        )
    else:
        res.fail(f"Python {platform.python_version()} is too old")


def check_parameters(res: Results) -> None:
    errors: List[str] = []

    ssid_bytes = SSID.encode("utf-8")
    if not SSID or len(ssid_bytes) > 32 or "\n" in SSID or "\r" in SSID:
        errors.append("SSID must be 1..32 bytes and contain no line breaks")

    password_bytes = WIFI_PASSWORD.encode("utf-8")
    if not (8 <= len(password_bytes) <= 63):
        errors.append("Wi-Fi password must be 8..63 bytes")
    elif not all(32 <= ord(ch) <= 126 for ch in WIFI_PASSWORD):
        errors.append("Wi-Fi password must use printable ASCII characters")

    if BAND != "2.4":
        errors.append("BAND must be '2.4' (only 2.4 GHz is supported)")
    if not isinstance(CHANNEL, int) or not (1 <= CHANNEL <= 13):
        errors.append("CHANNEL must be between 1 and 13")
    if not re.fullmatch(r"[A-Z]{2}", COUNTRY):
        errors.append("COUNTRY must be a two-letter uppercase code")

    try:
        network = ipaddress.ip_network(AP_CIDR, strict=False)
        ap_addr = ipaddress.ip_address(AP_IP)
        start = ipaddress.ip_address(DHCP_START)
        end = ipaddress.ip_address(DHCP_END)
        if network.prefixlen != AP_PREFIX:
            errors.append(f"AP_CIDR must use /{AP_PREFIX}")
        if ap_addr not in network:
            errors.append("AP_IP is not inside AP_CIDR")
        if ap_addr in (network.network_address, network.broadcast_address):
            errors.append("AP_IP must not be the network or broadcast address")
        if start not in network or end not in network:
            errors.append("DHCP range is not inside AP_CIDR")
        if int(start) > int(end):
            errors.append("DHCP_START must not be greater than DHCP_END")
        if int(ap_addr) in range(int(start), int(end) + 1):
            errors.append("DHCP range must not include AP_IP")
    except ValueError as exc:
        errors.append(f"invalid IP configuration: {exc}")

    if AP_IFACE == UPLINK_IFACE:
        errors.append("AP_IFACE and UPLINK_IFACE must differ")

    if errors:
        for error in errors:
            res.fail(error)
    else:
        res.ok(
            f"parameters valid (SSID={SSID}, channel={CHANNEL}, "
            f"country={COUNTRY}, AP={AP_IP}/{AP_PREFIX})"
        )


def check_interfaces(res: Results) -> None:
    for iface in (AP_IFACE, UPLINK_IFACE):
        if Path(f"/sys/class/net/{iface}").exists():
            res.ok(f"interface {iface} exists")
        else:
            res.fail(f"interface {iface} not found")

    cp = run(["ip", "-4", "route", "show", "default"], check=False)
    if cp.returncode != 0:
        res.fail("cannot read IPv4 routes with 'ip route'")
    elif not cp.stdout.strip():
        res.fail("no IPv4 default route")
    elif f"dev {UPLINK_IFACE}" not in cp.stdout:
        res.fail(f"IPv4 default route does not use {UPLINK_IFACE}")
    else:
        res.ok(f"IPv4 default route uses {UPLINK_IFACE}")


def regulatory_db_rejected() -> bool:
    """Return True if the kernel refused to load the regulatory database.

    Vendor kernels are often built with CONFIG_CFG80211_REQUIRE_SIGNED_REGDB=y
    but no trusted keys, so cfg80211 discards the signed Debian database and
    falls back to the built-in world domain.  'iw reg set' then has nothing to
    apply, which looks like a failed deployment but is a kernel limitation.
    """
    cp = run(
        ["journalctl", "-k", "-b", "--no-pager", "-o", "cat"], check=False
    )
    output = cp.stdout or ""
    return bool(
        re.search(
            r"regulatory\.db (?:is malformed|.*signature is missing/invalid)",
            output,
            re.IGNORECASE,
        )
    )


def channel_10_allowed_by_world_domain() -> bool:
    """Check that 'iw reg get' permits 2457 MHz in the current domain."""
    cp = run(["iw", "reg", "get"], check=False)
    if cp.returncode != 0:
        return False
    for line in cp.stdout.splitlines():
        numbers = re.findall(r"\d+", line.split("@")[0])
        if len(numbers) >= 2:
            low, high = int(numbers[0]), int(numbers[1])
            if low <= 2457 <= high:
                return True
    return False


def check_wifi(res: Results, mode: str = "check") -> None:
    if not command_path("iw"):
        if mode == "deploy":
            res.warn("'iw' is not installed yet; deployment will install it and re-check")
        else:
            res.fail("'iw' is not installed")
        return

    cp = run(["iw", "list"], check=False)
    if cp.returncode != 0:
        res.fail("'iw list' failed; cannot check AP mode support")
    else:
        text = cp.stdout
        if "Supported interface modes:" not in text:
            res.fail("'iw list' does not report supported interface modes")
        else:
            mode_block = text.split("Supported interface modes:", 1)[1].split(
                "\n\n", 1
            )[0]
            if re.search(r"^\s*\*\s*AP\s*$", mode_block, re.MULTILINE):
                res.ok(f"{AP_IFACE} driver advertises AP mode")
            else:
                res.fail(f"{AP_IFACE} driver does not advertise AP mode")

        if re.search(r"^\s*\*\s*2457(?:\.0)?\s*MHz", text, re.MULTILINE):
            res.ok("2.4 GHz channel 10 (2457 MHz) is available")
        elif re.search(r"^\s*\*\s*(24[0-9]{2})(?:\.0)?\s*MHz", text, re.MULTILINE):
            res.warn(
                "channel 10 (2457 MHz) is not listed; the 2.4 GHz band is "
                "present, so the regulatory domain may need to be set"
            )
        else:
            res.fail("no 2.4 GHz frequencies reported by 'iw list'")

    cp = run(["iw", "dev"], check=False)
    if cp.returncode == 0 and re.search(
        rf"Interface\s+{re.escape(AP_IFACE)}\b", cp.stdout
    ):
        res.ok(f"'iw dev' sees {AP_IFACE}")
    else:
        res.fail(f"'iw dev' does not see {AP_IFACE}")

    if command_path("rfkill"):
        cp = run(["rfkill", "list", "wifi"], check=False)
        if cp.returncode == 0:
            blocks = cp.stdout.splitlines()
            hard = any(
                re.search(r"Hard blocked:\s*yes", line) for line in blocks
            )
            soft = any(
                re.search(r"Soft blocked:\s*yes", line) for line in blocks
            )
            if hard:
                res.fail("Wi-Fi is hard-blocked by rfkill")
            elif soft:
                res.warn(
                    "Wi-Fi is soft-blocked; deployment will run 'rfkill unblock wifi'"
                )
            else:
                res.ok("Wi-Fi is not rfkill-blocked")
        else:
            res.warn("cannot read rfkill state")
    elif mode == "deploy":
        res.warn("'rfkill' is not installed yet; deployment will install it")
    else:
        res.fail("'rfkill' is not installed")

    cp = run(["iw", "reg", "get"], check=False)
    if cp.returncode == 0:
        if re.search(r"^country\s+RU:", cp.stdout, re.MULTILINE):
            res.ok("regulatory domain is RU")
        elif regulatory_db_rejected():
            allowed = (
                " and channel 10 (2457 MHz) is allowed at 20 dBm"
                if channel_10_allowed_by_world_domain()
                else ""
            )
            res.warn(
                "kernel rejected the signed regulatory database, so the "
                "built-in world domain (country 00) is used"
                + allowed
                + "; 'iw reg set RU' cannot take effect on this kernel and "
                "does not affect a 2.4 GHz AP on channel 10"
            )
        else:
            res.warn(
                "regulatory domain is not RU; the 2.4 GHz channel plan follows "
                "the current domain. Set it with 'iw reg set RU' if needed"
            )


def check_packages(res: Results, mode: str) -> List[str]:
    missing = [pkg for pkg in REQUIRED_PACKAGES if not package_installed(pkg)]
    if not missing:
        res.ok("required packages are installed")
    elif mode == "check":
        res.fail("missing packages: " + ", ".join(missing))
    elif mode == "dry-run":
        res.warn("packages would be installed: " + ", ".join(missing))
    else:
        log("INFO", "packages to install: " + ", ".join(missing))
    return missing


def package_installed(package: str) -> bool:
    cp = run(
        ["dpkg-query", "-W", "-f=${Status}", package],
        check=False,
    )
    return cp.returncode == 0 and "install ok installed" in cp.stdout


def check_ports(res: Results) -> None:
    cp = run(["ss", "-H", "-lntup"], check=False)
    if cp.returncode != 0:
        res.warn("cannot inspect listening ports with 'ss'")
        return

    conflicts: List[str] = []
    seen: set = set()
    for line in cp.stdout.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        local = fields[4]
        if ":" not in local:
            continue
        port_text = local.rsplit(":", 1)[1]
        if not port_text.isdigit():
            continue
        port = int(port_text)
        if port not in WATCHED_PORTS:
            continue
        match = re.search(r'users:\(\("([^"]+)"', line)
        process = match.group(1) if match else "unknown"
        key = (port, process)
        if key in seen:
            continue
        seen.add(key)
        if process == "unknown":
            res.warn(f"port {port} is in use by an unknown process")
        elif process not in WATCHED_PORTS[port]:
            conflicts.append(f"port {port} is held by {process}")

    if conflicts:
        for conflict in conflicts:
            res.fail(conflict)
    else:
        res.ok("no conflicting listeners on 53/67/5353/9050/9040")


def check_time(res: Results, mode: str) -> None:
    synced, detail = time_sync_state()
    if synced:
        res.ok(f"system time is synchronized ({detail})")
    elif mode == "deploy":
        res.warn(f"system time is not synchronized yet ({detail}); deployment will wait")
    else:
        res.warn(f"system time is not synchronized ({detail})")


def time_sync_state() -> Tuple[bool, str]:
    cp = run(
        ["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
        check=False,
    )
    if cp.returncode == 0:
        value = cp.stdout.strip().lower()
        if value == "yes":
            return True, "timedatectl reports NTPSynchronized=yes"
        if value == "no":
            timedatectl_detail = "timedatectl reports NTPSynchronized=no"
        else:
            timedatectl_detail = f"timedatectl returned {value!r}"
    else:
        timedatectl_detail = "timedatectl unavailable"

    cp = run(["chronyc", "tracking"], check=False)
    if cp.returncode == 0:
        leap = re.search(r"Leap status\s*:\s*(\w+)", cp.stdout)
        offset = re.search(r"System time\s*:\s*([0-9.]+)\s*seconds", cp.stdout)
        if (
            leap
            and leap.group(1).lower() == "normal"
            and offset
            and float(offset.group(1)) < 5.0
        ):
            return True, "chrony reports a normal leap status and small offset"
        return False, "chrony is not synchronized"

    return False, timedatectl_detail


def wait_for_time_sync(timeout: int = 180) -> None:
    deadline = time.monotonic() + timeout
    last_report = 0.0
    while time.monotonic() < deadline:
        synced, detail = time_sync_state()
        if synced:
            log("PASS", f"system time synchronized ({detail})")
            return
        now = time.monotonic()
        if now - last_report >= 15:
            log("INFO", f"waiting for time synchronization ({detail})")
            last_report = now
        time.sleep(5)
    raise DeployError(
        "system time did not synchronize within "
        f"{timeout}s; Tor TLS/WebTunnel cannot work reliably"
    )


# ---------------------------------------------------------------------------
# Bridge and binary validation
# ---------------------------------------------------------------------------


def valid_address_port(value: str) -> bool:
    match = re.fullmatch(
        r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):(\d{1,5})", value
    )
    if not match:
        return False
    port = int(match.group(2))
    return 1 <= port <= 65535


def validate_bridge_line(line: str) -> Tuple[bool, str]:
    if "\n" in line or "\r" in line:
        return False, "line contains a line break"
    tokens = line.split()
    if len(tokens) < 4:
        return False, "too few fields"
    if tokens[0] != "webtunnel":
        return False, "transport must be 'webtunnel'"
    if not valid_address_port(tokens[1]):
        return False, "invalid address:port"
    if not re.fullmatch(r"[0-9A-Fa-f]{40}", tokens[2]):
        return False, "fingerprint must be exactly 40 hex characters"

    url_tokens = [token for token in tokens[3:] if token.startswith("url=")]
    if len(url_tokens) != 1:
        return False, "exactly one url= field is required"
    url = url_tokens[0][4:]
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        return False, "url must be an https:// URL with a host"
    if "#" in url:
        return False, "url fragments are not supported"

    ver_tokens = [token for token in tokens[3:] if token.startswith("ver=")]
    if len(ver_tokens) != 1:
        return False, "exactly one ver= field is required"
    if not re.fullmatch(r"ver=\d+\.\d+\.\d+", ver_tokens[0]):
        return False, "invalid ver= value"

    for token in tokens[3:]:
        if token.startswith("url=") or token.startswith("ver="):
            continue
        if not re.fullmatch(r"[A-Za-z0-9_.-]+=\S+", token):
            return False, "unexpected field"

    return True, ""


def load_bridges(res: Results) -> List[str]:
    if not BRIDGE_FILE.exists():
        res.fail(f"bridge file not found: {BRIDGE_FILE}")
        return []

    bridges: List[str] = []
    seen: set = set()
    errors: List[str] = []
    for lineno, raw in enumerate(
        read_text(BRIDGE_FILE).splitlines(), start=1
    ):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line in seen:
            continue
        valid, reason = validate_bridge_line(line)
        if not valid:
            errors.append(f"line {lineno}: {reason}")
            continue
        seen.add(line)
        bridges.append(line)

    if errors:
        for error in errors:
            res.fail(f"invalid bridge file entry: {error}")
    if not bridges:
        res.fail("bridge file contains no usable WebTunnel bridge lines")
    elif not errors:
        res.ok(f"bridge file contains {len(bridges)} unique valid bridge line(s)")
    return bridges


def check_binary(res: Results) -> None:
    if not BINARY_FILE.exists():
        res.fail(f"missing WebTunnel client: {BINARY_FILE}")
        return
    if not BINARY_SHA256_FILE.exists():
        res.fail(f"missing SHA256 file: {BINARY_SHA256_FILE}")
        return

    expected = parse_sha256_file(BINARY_SHA256_FILE)
    if not expected:
        res.fail(f"cannot parse SHA256 file: {BINARY_SHA256_FILE}")
        return
    actual = sha256_file(BINARY_FILE)
    if actual != expected:
        res.fail("WebTunnel client SHA256 mismatch")
        return
    res.ok("WebTunnel client SHA256 matches bin/webtunnel-client.sha256")

    mode = BINARY_FILE.stat().st_mode
    if mode & 0o111:
        res.ok("WebTunnel client is executable")
    else:
        res.fail("WebTunnel client is not executable")

    if command_path("file"):
        cp = run(["file", str(BINARY_FILE)], check=False)
        if cp.returncode == 0:
            output = cp.stdout
            if "ARM aarch64" in output:
                res.ok("WebTunnel client is an arm64 binary")
            else:
                res.fail("WebTunnel client is not an arm64 binary")
            if "statically linked" in output:
                res.ok("WebTunnel client is statically linked")
            else:
                res.warn("WebTunnel client does not look statically linked")


# ---------------------------------------------------------------------------
# Configuration rendering
# ---------------------------------------------------------------------------


def render_hostapd() -> str:
    return f"""# Managed by {MANAGED_MARKER}; do not edit manually.
driver=nl80211
interface={AP_IFACE}
ctrl_interface=/run/hostapd
ctrl_interface_group=0
ssid={SSID}
hw_mode=g
channel={CHANNEL}
country_code={COUNTRY}
ieee80211d=1
ieee80211n=1
wmm_enabled=1
auth_algs=1
wpa=2
wpa_key_mgmt=WPA-PSK
wpa_pairwise=CCMP
rsn_pairwise=CCMP
wpa_passphrase={WIFI_PASSWORD}
ap_isolate=1
macaddr_acl=0
ignore_broadcast_ssid=0
"""


def render_dnsmasq() -> str:
    return f"""# Managed by {MANAGED_MARKER}; do not edit manually.
interface={AP_IFACE}
bind-dynamic
except-interface={UPLINK_IFACE}
domain-needed
bogus-priv
no-resolv
no-hosts
server=127.0.0.1#5353
dhcp-range={DHCP_START},{DHCP_END},255.255.255.0,{DHCP_LEASE_TIME}
dhcp-option=option:router,{AP_IP}
dhcp-option=option:dns-server,{AP_IP}
dhcp-authoritative
dhcp-leasefile=/var/lib/misc/dnsmasq.leases
log-dhcp
"""


def render_networkmanager() -> str:
    return f"""# Managed by {MANAGED_MARKER}; do not edit manually.
[keyfile]
unmanaged-devices=interface-name:{AP_IFACE};interface-name:p2p-dev-{AP_IFACE}
"""


def render_wlan0_service() -> str:
    return f"""# Managed by {MANAGED_MARKER}; do not edit manually.
[Unit]
Description=Configure {AP_IFACE} for the Tor gateway
Documentation=file:///etc/hostapd/hostapd.conf
After=systemd-udevd.service NetworkManager.service nftables.service sys-subsystem-net-devices-{AP_IFACE}.device
Wants=NetworkManager.service sys-subsystem-net-devices-{AP_IFACE}.device
Requires=nftables.service
Before=hostapd.service dnsmasq.service tor@default.service
ConditionPathExists=/sys/class/net/{AP_IFACE}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-/usr/sbin/rfkill unblock wifi
ExecStartPre=-/usr/sbin/sysctl -q -w net.ipv6.conf.{AP_IFACE}.disable_ipv6=1
ExecStartPre=-/usr/sbin/iw reg set {COUNTRY}
ExecStart=/usr/bin/ip link set {AP_IFACE} up
ExecStart=/usr/bin/ip addr replace {AP_IP}/{AP_PREFIX} dev {AP_IFACE}
ExecStart=-/usr/sbin/iw dev {AP_IFACE} set power_save off

[Install]
WantedBy=multi-user.target
"""


def render_sysctl() -> str:
    return f"""# Managed by {MANAGED_MARKER}; do not edit manually.
net.ipv4.ip_forward=0
net.ipv4.conf.all.forwarding=0
net.ipv4.conf.default.forwarding=0
net.ipv4.conf.{AP_IFACE}.forwarding=0
net.ipv4.conf.{UPLINK_IFACE}.forwarding=0
net.ipv6.conf.{AP_IFACE}.disable_ipv6=1
"""


def render_nftables() -> str:
    return f"""#!/usr/sbin/nft -f
# Managed by {MANAGED_MARKER}; do not edit manually.
#
# Client traffic policy:
#   DHCP -> dnsmasq
#   DNS  -> dnsmasq on {AP_IP}:53 -> Tor DNSPort 127.0.0.1:5353
#   TCP  -> Tor TransPort 0.0.0.0:9040
#   everything else (UDP, ICMP, IPv6, private/link-local/multicast) -> drop
#
# No NAT/masquerade is configured.  ip_forward=0 is the fail-closed default.

table inet tor_gateway {{
    set private_dests {{
        type ipv4_addr
        flags interval
        elements = {{
            0.0.0.0/8,
            10.0.0.0/8,
            127.0.0.0/8,
            169.254.0.0/16,
            172.16.0.0/12,
            192.168.0.0/16,
            224.0.0.0/4,
            240.0.0.0/4
        }}
    }}

    counter dns_redirect {{ }}
    counter tcp_redirect {{ }}
    counter udp_drop {{ }}
    counter icmp_drop {{ }}
    counter ipv6_drop {{ }}
    counter private_drop {{ }}
    counter other_drop {{ }}
    counter input_drop {{ }}
    counter forward_drop {{ }}
    counter tor_lan_drop {{ }}

    chain prerouting_filter {{
        # Filter-type chain at mangle priority: always evaluated, and before
        # the NAT chain below.  This is where all blocking happens, so the
        # policy does not depend on NAT-chain traversal rules.
        type filter hook prerouting priority mangle; policy accept;

        iifname != "{AP_IFACE}" return

        # IPv6 is not supported for clients.
        meta nfproto ipv6 counter name ipv6_drop drop

        # DHCP requests must reach dnsmasq before the private-address drop
        # (DHCPDISCOVER is broadcast, i.e. inside 240.0.0.0/4).
        udp dport 67 accept

        # DNS from clients, including clients that ignore DHCP and use 8.8.8.8.
        # The NAT chain below redirects it to dnsmasq.
        meta l4proto {{ tcp, udp }} th dport 53 accept

        # No access to the local LAN, link-local, loopback, multicast, etc.
        # Must happen before the TCP redirect, otherwise a client could reach
        # 192.168.1.0/24 through Tor's exit.
        ip daddr @private_dests counter name private_drop drop

        # All remaining TCP is redirected to Tor below.
        ip protocol tcp accept

        # Remaining UDP, ICMP, and other IPv4 protocols are blocked.
        ip protocol udp counter name udp_drop drop
        ip protocol icmp counter name icmp_drop drop
        counter name other_drop drop
    }}

    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;

        iifname != "{AP_IFACE}" return

        # DNS from clients is answered by dnsmasq, which forwards to Tor.
        meta l4proto {{ tcp, udp }} th dport 53 counter name dns_redirect redirect to :53

        # All remaining TCP goes to Tor TransPort.
        ip protocol tcp counter name tcp_redirect redirect to :9040
    }}

    chain input {{
        type filter hook input priority filter; policy drop;

        iifname "lo" accept

        # TransPort is bound to 0.0.0.0; never expose it on the uplink.
        iifname "{UPLINK_IFACE}" tcp dport 9040 counter name tor_lan_drop drop

        # SSH management only from the uplink.
        iifname "{UPLINK_IFACE}" tcp dport 22 accept
        iifname "{UPLINK_IFACE}" udp dport 68 accept
        # Keep the host's own IPv6 stack usable on the uplink: neighbour
        # discovery, router advertisements and DHCPv6 all come from a
        # link-local source / go to a multicast destination.  Global ICMPv6
        # and AP-client IPv6 stay blocked (see prerouting, disable_ipv6=1).
        iifname "{UPLINK_IFACE}" meta l4proto ipv6-icmp ip6 saddr fe80::/10 accept
        iifname "{UPLINK_IFACE}" meta l4proto ipv6-icmp ip6 daddr ff02::/16 accept
        iifname "{UPLINK_IFACE}" udp dport 546 accept

        # DHCP and DNS for AP clients.
        iifname "{AP_IFACE}" udp dport 67 accept
        iifname "{AP_IFACE}" ip daddr {AP_IP} udp dport 53 accept
        iifname "{AP_IFACE}" ip daddr {AP_IP} tcp dport 53 accept

        # Redirected client TCP lands on TransPort.
        iifname "{AP_IFACE}" ip daddr {AP_IP} tcp dport 9040 accept

        ct state established,related accept
        counter name input_drop drop
    }}

    chain forward {{
        type filter hook forward priority filter; policy drop;
        counter name forward_drop drop
    }}
}}
"""


def render_nftables_conf() -> str:
    return f"""#!/usr/sbin/nft -f
# Managed by {MANAGED_MARKER}; do not edit manually.
flush ruleset
include "/etc/nftables.d/*.nft"
"""


def render_tor(bridges: Sequence[str]) -> str:
    bridge_lines = "\n".join(f"Bridge {line}" for line in bridges)
    return f"""# Managed by {MANAGED_MARKER}; do not edit manually.
# Contains secret WebTunnel bridge lines.  Readable only by root and {TOR_USER}.
SocksPort 127.0.0.1:9050
DNSPort 127.0.0.1:5353
TransPort 0.0.0.0:9040
UseBridges 1
ClientTransportPlugin webtunnel exec {INSTALLED_BINARY}
{bridge_lines}
"""


def render_torrc_block() -> str:
    return f"%include {TOR_CONF}\n"


def render_apparmor_block() -> str:
    return f"{INSTALLED_BINARY} Pix,\n"


def render_hostapd_dropin() -> str:
    return f"""# Managed by {MANAGED_MARKER}; do not edit manually.
[Unit]
After=wlan0-ip.service
Requires=wlan0-ip.service

[Service]
RuntimeDirectory=hostapd
RuntimeDirectoryMode=0755
"""


def render_dnsmasq_dropin() -> str:
    return f"""# Managed by {MANAGED_MARKER}; do not edit manually.
[Unit]
After=wlan0-ip.service
Requires=wlan0-ip.service
"""


def render_tor_dropin() -> str:
    return f"""# Managed by {MANAGED_MARKER}; do not edit manually.
[Unit]
After=wlan0-ip.service nftables.service time-sync.target network-online.target
Wants=wlan0-ip.service time-sync.target network-online.target
Requires=nftables.service
"""


# ---------------------------------------------------------------------------
# File writing
# ---------------------------------------------------------------------------


@dataclass
class FileSpec:
    path: Path
    content: str
    mode: int = 0o644
    owner: str = "root"
    group: str = "root"
    sensitive: bool = False


@dataclass
class BlockSpec:
    path: Path
    marker: str
    content: str
    mode: Optional[int] = None
    owner: Optional[str] = None
    group: Optional[str] = None
    sensitive: bool = False
    idempotent_line: Optional[str] = None


def resolve_owner(owner: Optional[str], group: Optional[str]) -> Tuple[int, int]:
    try:
        uid = pwd.getpwnam(owner).pw_uid if owner else -1
        gid = grp.getgrnam(group).gr_gid if group else -1
    except KeyError as exc:
        raise DeployError(f"cannot resolve owner/group {owner}:{group}: {exc}") from exc
    return uid, gid


def atomic_write(
    path: Path,
    content: str,
    mode: int,
    owner: Optional[str],
    group: Optional[str],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    uid, gid = resolve_owner(owner, group)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", dir=str(path.parent), text=True
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, mode)
        if uid != -1 or gid != -1:
            os.chown(tmp_name, uid, gid)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def file_matches(
    path: Path,
    content: str,
    mode: Optional[int],
    owner: Optional[str],
    group: Optional[str],
) -> bool:
    if not path.exists():
        return False
    try:
        if read_text(path) != content:
            return False
    except OSError:
        # Unreadable (for example hostapd.conf with mode 0600 while running
        # --dry-run from a user namespace).  Treat as needing an update; the
        # real deployment runs as root and can read it.
        return False
    current = path.stat()
    if mode is not None and stat.S_IMODE(current.st_mode) != mode:
        return False
    try:
        if owner is not None and current.st_uid != pwd.getpwnam(owner).pw_uid:
            return False
        if group is not None and current.st_gid != grp.getgrnam(group).gr_gid:
            return False
    except KeyError:
        # On a fresh image --dry-run may run before the Tor package creates
        # the debian-tor user/group.  Treat the file as needing an update.
        return False
    return True


def write_file_spec(spec: FileSpec) -> bool:
    if file_matches(spec.path, spec.content, spec.mode, spec.owner, spec.group):
        if VERBOSE:
            log("INFO", f"unchanged: {spec.path}")
        return False
    if DRY_RUN:
        log("PLAN", f"would write {spec.path} (mode {spec.mode:04o})")
        preview = redact_sensitive(spec.content) if spec.sensitive else spec.content
        print(preview.rstrip())
        print()
        return True
    atomic_write(spec.path, spec.content, spec.mode, spec.owner, spec.group)
    log("INFO", f"wrote {spec.path}")
    return True


def write_block_spec(spec: BlockSpec) -> bool:
    existing = read_text(spec.path)
    begin = f"# BEGIN {spec.marker}"
    end = f"# END {spec.marker}"
    block = f"{begin}\n{spec.content.rstrip()}\n{end}\n"

    if begin in existing and end in existing:
        pattern = re.compile(
            re.escape(begin) + r".*?" + re.escape(end) + r"\n?", re.DOTALL
        )
        new_content = pattern.sub(block, existing, count=1)
    elif begin in existing or end in existing:
        raise DeployError(f"corrupted managed block in {spec.path}")
    else:
        if spec.idempotent_line and spec.idempotent_line in existing:
            if VERBOSE:
                log("INFO", f"managed line already present: {spec.path}")
            return False
        new_content = existing
        if new_content and not new_content.endswith("\n"):
            new_content += "\n"
        if new_content:
            new_content += "\n"
        new_content += block

    if not new_content.endswith("\n"):
        new_content += "\n"

    current_stat = spec.path.stat() if spec.path.exists() else None
    mode = spec.mode
    if mode is None and current_stat is not None:
        mode = stat.S_IMODE(current_stat.st_mode)
    if mode is None:
        mode = 0o644

    owner = spec.owner
    group = spec.group
    if current_stat is not None:
        if owner is None:
            owner = pwd.getpwuid(current_stat.st_uid).pw_name
        if group is None:
            group = grp.getgrgid(current_stat.st_gid).gr_name

    if file_matches(spec.path, new_content, mode, owner, group):
        if VERBOSE:
            log("INFO", f"unchanged: {spec.path}")
        return False
    if DRY_RUN:
        log("PLAN", f"would update managed block in {spec.path}")
        preview = redact_sensitive(new_content) if spec.sensitive else new_content
        print(preview.rstrip())
        print()
        return True
    atomic_write(spec.path, new_content, mode, owner, group)
    log("INFO", f"updated managed block in {spec.path}")
    return True


def build_plan(bridges: Sequence[str]) -> List[object]:
    return [
        FileSpec(HOSTAPD_CONF, render_hostapd(), mode=0o600, sensitive=True),
        FileSpec(DNSMASQ_CONF, render_dnsmasq()),
        FileSpec(NM_CONF, render_networkmanager()),
        FileSpec(WLAN0_SERVICE, render_wlan0_service(), mode=0o644),
        FileSpec(SYSCTL_CONF, render_sysctl()),
        FileSpec(NFT_TABLE, render_nftables(), mode=0o644),
        FileSpec(NFTABLES_CONF, render_nftables_conf(), mode=0o644),
        FileSpec(TOR_CONF, render_tor(bridges), mode=0o640, group=TOR_USER, sensitive=True),
        BlockSpec(
            TORRC,
            f"{MANAGED_MARKER} tor include",
            render_torrc_block(),
            idempotent_line=f"%include {TOR_CONF}",
        ),
        BlockSpec(
            APPARMOR_LOCAL,
            f"{MANAGED_MARKER} apparmor",
            render_apparmor_block(),
            mode=0o644,
            owner="root",
            group="root",
            idempotent_line=f"{INSTALLED_BINARY} Pix,",
        ),
        FileSpec(HOSTAPD_DROPIN, render_hostapd_dropin()),
        FileSpec(DNSMASQ_DROPIN, render_dnsmasq_dropin()),
        FileSpec(TOR_DROPIN, render_tor_dropin()),
    ]


# ---------------------------------------------------------------------------
# Deployment actions
# ---------------------------------------------------------------------------


def install_packages() -> None:
    missing = [pkg for pkg in REQUIRED_PACKAGES if not package_installed(pkg)]
    if not missing:
        log("INFO", "all required packages are already installed")
        return
    if not command_path("apt-get"):
        raise DeployError("apt-get is not available; cannot install missing packages")

    log("INFO", "installing packages: " + ", ".join(missing))
    run(["apt-get", "update"], check=True, timeout=600)
    run(
        ["apt-get", "install", "-y", "--no-install-recommends", *missing],
        check=True,
        timeout=900,
        env={"DEBIAN_FRONTEND": "noninteractive"},
    )

    # A fresh package install may start default services.  Stop them before
    # writing the Tor-only configuration so no default path is left running.
    if "tor" in missing or "dnsmasq" in missing:
        for unit in ("tor@default.service", "dnsmasq.service"):
            run(["systemctl", "stop", unit], check=False)

    still_missing = [pkg for pkg in REQUIRED_PACKAGES if not package_installed(pkg)]
    if still_missing:
        raise DeployError(
            "packages still missing after apt-get: " + ", ".join(still_missing)
        )
    log("PASS", "required packages installed")


def install_binary() -> bool:
    expected = parse_sha256_file(BINARY_SHA256_FILE)
    if not expected:
        raise DeployError(f"cannot parse {BINARY_SHA256_FILE}")
    actual = sha256_file(BINARY_FILE)
    if actual != expected:
        raise DeployError("refusing to install WebTunnel client: SHA256 mismatch")

    installed_matches = False
    if INSTALLED_BINARY.exists():
        installed_matches = sha256_file(INSTALLED_BINARY) == expected
        installed_mode = stat.S_IMODE(INSTALLED_BINARY.stat().st_mode)
        installed_matches = installed_matches and installed_mode == 0o755

    if installed_matches:
        log("INFO", f"WebTunnel client already installed: {INSTALLED_BINARY}")
        return False

    if DRY_RUN:
        log("PLAN", f"would install {BINARY_FILE} -> {INSTALLED_BINARY} (0755)")
        return True

    INSTALLED_BINARY.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{INSTALLED_BINARY.name}.", dir=str(INSTALLED_BINARY.parent)
    )
    os.close(fd)
    try:
        shutil.copyfile(BINARY_FILE, tmp_name)
        os.chmod(tmp_name, 0o755)
        os.chown(tmp_name, 0, 0)
        os.replace(tmp_name, INSTALLED_BINARY)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    log("INFO", f"installed {INSTALLED_BINARY}")
    return True


def apply_sysctl() -> None:
    if DRY_RUN:
        log("PLAN", f"would apply {SYSCTL_CONF}")
        return
    run(["sysctl", "-p", str(SYSCTL_CONF)], check=True)
    log("INFO", "applied kernel parameters")


def reload_network_manager() -> None:
    if not unit_active("NetworkManager.service"):
        log("INFO", "NetworkManager is not active; nothing to reload")
        return
    if DRY_RUN:
        log("PLAN", "would reload NetworkManager and mark wlan0 unmanaged")
        return
    run(["systemctl", "reload", "NetworkManager.service"], check=False)
    if command_path("nmcli"):
        run(["nmcli", "general", "reload"], check=False)
        for iface in (AP_IFACE, f"p2p-dev-{AP_IFACE}"):
            run(["nmcli", "device", "set", iface, "managed", "no"], check=False)
    log("INFO", "NetworkManager reloaded")


def apparmor_enabled() -> bool:
    """Return True only if the kernel actually has AppArmor enabled."""
    try:
        value = read_text(Path("/sys/module/apparmor/parameters/enabled")).strip()
    except OSError:
        return False
    return value.upper().startswith("Y")


def apply_apparmor() -> None:
    profile = Path("/etc/apparmor.d/system_tor")
    if not profile.exists():
        log("WARN", f"AppArmor profile not found: {profile}")
        return
    if not apparmor_enabled():
        # The vendor kernel ships AppArmor built in but disabled.  Running
        # apparmor_parser against a disabled kernel only produces confusing
        # "interface file missing" noise, so skip it entirely.
        log(
            "WARN",
            "AppArmor is disabled in the kernel; system_tor profile is "
            "installed but cannot be enforced",
        )
        return
    if DRY_RUN:
        log("PLAN", f"would reload AppArmor profile {profile}")
        return
    parser = command_path("apparmor_parser") or "/usr/sbin/apparmor_parser"
    cp = run([parser, "-r", str(profile)], check=False)
    if cp.returncode != 0:
        log(
            "WARN",
            "could not reload the system_tor AppArmor profile: "
            + redact_text((cp.stderr or cp.stdout).strip()),
        )
    else:
        log("INFO", "reloaded system_tor AppArmor profile")


def unit_exists(unit: str) -> bool:
    cp = run(["systemctl", "cat", unit], check=False)
    return cp.returncode == 0


def ensure_runtime_dir(path: Path, owner: str, mode: int) -> None:
    if DRY_RUN:
        return
    path.mkdir(parents=True, exist_ok=True)
    uid, gid = resolve_owner(owner, owner)
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def unit_active(unit: str) -> bool:
    cp = run(["systemctl", "is-active", "--quiet", unit], check=False)
    return cp.returncode == 0


def unit_enabled(unit: str) -> bool:
    cp = run(["systemctl", "is-enabled", unit], check=False)
    if cp.returncode != 0:
        return False
    # "static" and "indirect" units cannot be enabled; they are not a boot
    # problem.  Only report units that systemd will actually start.
    return cp.stdout.strip() in ("enabled", "enabled-runtime", "alias")


def unit_will_start(unit: str) -> bool:
    """Return True if the unit is enabled or pulled in by another unit."""
    cp = run(["systemctl", "is-enabled", unit], check=False)
    if cp.returncode != 0:
        return False
    return cp.stdout.strip() in (
        "enabled",
        "enabled-runtime",
        "alias",
        "static",
        "indirect",
    )


def disable_units() -> None:
    for unit in DISABLED_UNITS:
        if not unit_exists(unit):
            continue
        if DRY_RUN:
            action = "disable, stop and mask" if unit in MASKED_UNITS else "disable and stop"
            log("PLAN", f"would {action} {unit}")
            continue
        run(["systemctl", "disable", "--now", unit], check=False)
        if unit in MASKED_UNITS:
            # wpa_supplicant.service is aliased as dbus-fi.w1.wpa_supplicant1
            # and is D-Bus activated, so a plain 'disable' still allows
            # NetworkManager to start it on demand.
            run(["systemctl", "mask", unit], check=False)
            log("INFO", f"disabled and masked {unit}")
        else:
            log("INFO", f"disabled {unit}")

    if DRY_RUN:
        return
    # NetworkManager may still be tearing down its own wpa_supplicant for
    # wlan0.  Give it a moment so that hostapd can take over the interface.
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and wpa_supplicant_running():
        time.sleep(0.5)
    if wpa_supplicant_running():
        log("WARN", "wpa_supplicant is still running; hostapd may need a restart")


def wpa_supplicant_running() -> bool:
    cp = run(["pgrep", "-x", "wpa_supplicant"], check=False)
    return cp.returncode == 0 and bool(cp.stdout.strip())


def service_diagnostics(unit: str) -> str:
    cp = run(
        ["journalctl", "-u", unit, "-n", "25", "--no-pager", "-o", "cat"],
        check=False,
    )
    output = (cp.stdout or "").strip()
    if not output:
        return ""
    return redact_text(output)


def ensure_service(unit: str, restart: bool) -> None:
    if DRY_RUN:
        action = "restart" if restart else "start if inactive"
        log("PLAN", f"would {action} {unit}")
        return
    if restart:
        cp = run(["systemctl", "restart", unit], check=False)
        action = "restart"
    elif not unit_active(unit):
        cp = run(["systemctl", "start", unit], check=False)
        action = "start"
    else:
        log("INFO", f"{unit} is already active")
        return
    if cp.returncode != 0:
        details = service_diagnostics(unit)
        message = f"{unit} failed to {action}"
        if details:
            message += ":\n" + details
        raise DeployError(message)
    log("PASS", f"{unit} {action}ed")


def unblock_wifi() -> None:
    """Clear a soft rfkill block before hostapd validates the interface."""
    if not command_path("rfkill"):
        return
    cp = run(["rfkill", "list", "wifi"], check=False)
    if cp.returncode != 0 or not re.search(r"Soft blocked:\s*yes", cp.stdout):
        return
    if DRY_RUN:
        log("PLAN", "would run 'rfkill unblock wifi'")
        return
    run(["rfkill", "unblock", "wifi"], check=False)
    log("INFO", "unblocked Wi-Fi with rfkill")


HOSTAPD_PROBE_IFACE = "tgprobe"


def hostapd_config_check(path: Path) -> Tuple[bool, str]:
    """Validate a hostapd config without touching the real radio.

    hostapd has no --test mode (`-t` only adds timestamps).  The supported way
    to check a config is to start hostapd against an interface that does not
    exist: hostapd parses and validates the whole file, then fails only because
    the device is missing.  Any *configuration* error is reported before that,
    so it can be detected from the output.
    """
    probe = f"{HOSTAPD_PROBE_IFACE}{os.urandom(3).hex()}"
    if Path(f"/sys/class/net/{probe}").exists():
        return True, "skipped: could not pick a free probe interface name"

    try:
        cp = run(["hostapd", "-i", probe, str(path)], check=False, timeout=20)
    except DeployError as exc:
        # A timeout means hostapd got past config parsing and started waiting
        # on the (unexpectedly existing) interface, i.e. the file is valid.
        if "timed out" in str(exc):
            return True, "config parsed; hostapd probe timed out"
        raise

    output = ((cp.stdout or "") + (cp.stderr or "")).strip()
    if re.search(r"\b\d+ errors? found in configuration file", output):
        return False, output
    if "Error in configuration file" in output:
        return False, output
    if re.search(
        rf"Failed to set up interface with {re.escape(str(path))}", output
    ):
        return False, output
    if (
        cp.returncode == 0
        or "No such device" in output
        or "driver initialization failed" in output
    ):
        return True, output
    return False, output


def validate_configs_or_raise() -> None:
    # tor@default.service creates /run/tor in ExecStartPre before running its
    # own --verify-config.  Mirror that here for the very first deployment.
    ensure_runtime_dir(Path("/run/tor"), TOR_USER, 0o2755)
    checks = [
        (
            [
                "dnsmasq",
                "--test",
                "--conf-dir=/etc/dnsmasq.d,.dpkg-dist,.dpkg-old,.dpkg-new",
            ],
            "dnsmasq configuration",
        ),
        (["nft", "-c", "-f", str(NFTABLES_CONF)], "nftables configuration"),
        (
            [
                "tor",
                "--defaults-torrc",
                str(TOR_DEFAULTS),
                "--verify-config",
                "-f",
                str(TORRC),
            ],
            "Tor configuration",
        ),
    ]
    for cmd, label in checks:
        cp = run(cmd, check=False, timeout=60)
        if cp.returncode != 0:
            detail = (cp.stderr or cp.stdout or "").strip()
            raise DeployError(
                f"{label} check failed"
                + (f": {redact_text(detail)}" if detail else "")
            )
        log("PASS", f"{label} check passed")

    ok, detail = hostapd_config_check(HOSTAPD_CONF)
    if not ok:
        raise DeployError(
            "hostapd configuration check failed"
            + (f": {redact_text(detail)}" if detail else "")
        )
    log("PASS", "hostapd configuration check passed")


def nm_device_state(iface: str) -> Optional[str]:
    """Return the NetworkManager state, '' if absent, None if unknown."""
    if not command_path("nmcli"):
        return None
    cp = run(["nmcli", "-t", "-f", "DEVICE,STATE", "device", "status"], check=False)
    if cp.returncode != 0:
        return None
    for line in cp.stdout.splitlines():
        if ":" not in line:
            continue
        device, state = line.split(":", 1)
        if device == iface:
            return state
    return ""


def ensure_ap_iface_unmanaged(timeout: int = 15) -> bool:
    """Make sure NetworkManager releases the AP interface before hostapd."""
    if not unit_active("NetworkManager.service"):
        return True
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = nm_device_state(AP_IFACE)
        if state is None or state in ("", "unmanaged"):
            return True
        run(["nmcli", "device", "set", AP_IFACE, "managed", "no"], check=False)
        time.sleep(1)

    state = nm_device_state(AP_IFACE)
    if state is None or state in ("", "unmanaged"):
        return True
    log(
        "WARN",
        f"NetworkManager still manages {AP_IFACE} (state {state!r}); "
        f"run 'nmcli device set {AP_IFACE} managed no' if hostapd fails",
    )
    return False


def wait_for_ap(timeout: int = 45) -> bool:
    """Wait until hostapd reports the interface in AP mode."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        cp = run(["iw", "dev", AP_IFACE, "info"], check=False)
        if cp.returncode == 0 and re.search(
            r"^\s*type\s+AP\s*$", cp.stdout, re.MULTILINE
        ):
            return True
        time.sleep(1)
    return False


def enable_services(changed: Dict[Path, bool], binary_changed: bool) -> None:
    if DRY_RUN:
        for unit in SERVICE_UNITS:
            if unit == "tor@default.service":
                log("PLAN", "would enable tor.service (starts tor@default at boot)")
            else:
                log("PLAN", f"would enable {unit}")
        return

    run(["systemctl", "daemon-reload"], check=True)
    # tor@default.service is a static template instance pulled in by the
    # tor-generator through tor.service; enabling it directly is a no-op and
    # only produces a warning.  Enable the master unit instead.
    enable_units = [unit for unit in SERVICE_UNITS if unit != "tor@default.service"]
    run(["systemctl", "enable", *enable_units], check=True)
    run(["systemctl", "enable", "tor.service"], check=False)

    wlan0_changed = (
        changed.get(WLAN0_SERVICE, False)
        or changed.get(NM_CONF, False)
        or changed.get(SYSCTL_CONF, False)
    )
    nft_changed = changed.get(NFT_TABLE, False) or changed.get(NFTABLES_CONF, False)
    hostapd_changed = (
        changed.get(HOSTAPD_CONF, False)
        or changed.get(HOSTAPD_DROPIN, False)
        or wlan0_changed
    )
    dnsmasq_changed = (
        changed.get(DNSMASQ_CONF, False)
        or changed.get(DNSMASQ_DROPIN, False)
        or wlan0_changed
    )
    tor_changed = (
        changed.get(TOR_CONF, False)
        or changed.get(TORRC, False)
        or changed.get(APPARMOR_LOCAL, False)
        or changed.get(TOR_DROPIN, False)
        or binary_changed
        or wlan0_changed
    )

    ensure_ap_iface_unmanaged()
    ensure_service("wlan0-ip.service", restart=wlan0_changed)
    ensure_service("nftables.service", restart=nft_changed)
    ensure_service("hostapd.service", restart=hostapd_changed)
    ensure_service("dnsmasq.service", restart=dnsmasq_changed)
    ensure_service("tor@default.service", restart=tor_changed)


def tor_invocation_id() -> str:
    cp = run(
        ["systemctl", "show", "-p", "InvocationID", "--value", "tor@default.service"],
        check=False,
    )
    return cp.stdout.strip()


def tor_bootstrapped() -> Tuple[bool, str]:
    if not unit_active("tor@default.service"):
        return False, "tor@default.service is not active"
    invocation = tor_invocation_id()
    cmd = ["journalctl", "-u", "tor@default.service", "--no-pager", "-o", "cat"]
    if invocation:
        cmd.extend(["_SYSTEMD_INVOCATION_ID=" + invocation])
    else:
        cmd.append("-b")
    cp = run(cmd, check=False)
    if cp.returncode != 0:
        return False, "cannot read the Tor journal"
    if "Bootstrapped 100% (done)" in cp.stdout:
        return True, "Tor bootstrapped 100%"
    return False, "Tor has not logged 'Bootstrapped 100% (done)'"


def wait_for_tor_bootstrap(timeout: int = 240) -> bool:
    deadline = time.monotonic() + timeout
    last_report = 0.0
    while time.monotonic() < deadline:
        ok, detail = tor_bootstrapped()
        if ok:
            log("PASS", detail)
            return True
        now = time.monotonic()
        if now - last_report >= 15:
            log("INFO", f"waiting for Tor bootstrap ({detail})")
            last_report = now
        time.sleep(5)
    log(
        "WARN",
        "Tor has not bootstrapped yet; run --verify after checking the bridge "
        "and Tor journal",
    )
    return False


def deploy(plan: Sequence[object], bridges: Sequence[str]) -> None:
    log("INFO", "starting deployment")
    install_packages()

    # Re-check Wi-Fi support after installing iw/rfkill on a minimal image.
    post_install = Results()
    check_wifi(post_install, "check")
    if post_install.failures:
        raise DeployError("Wi-Fi AP support check failed after package installation")

    wait_for_time_sync()

    changed: Dict[Path, bool] = {}
    for spec in plan:
        if isinstance(spec, FileSpec):
            changed[spec.path] = write_file_spec(spec)
        elif isinstance(spec, BlockSpec):
            changed[spec.path] = write_block_spec(spec)
        else:
            raise DeployError(f"unknown plan entry: {spec!r}")

    binary_changed = install_binary()
    apply_sysctl()
    reload_network_manager()
    apply_apparmor()
    disable_units()
    unblock_wifi()
    validate_configs_or_raise()
    enable_services(changed, binary_changed)

    if not wait_for_ap():
        # NetworkManager or a leftover supplicant can take a moment to release
        # the interface.  One explicit restart is a cheap retry.
        log("WARN", "AP mode not reported yet; restarting hostapd once")
        cp = run(["systemctl", "restart", "hostapd.service"], check=False)
        if cp.returncode != 0:
            log("WARN", f"hostapd restart failed: {redact_text((cp.stderr or '').strip())}")
        if not wait_for_ap():
            details = service_diagnostics("hostapd.service")
            message = "hostapd did not bring up AP mode on " + AP_IFACE
            if details:
                message += ":\n" + details
            raise DeployError(message)
    log("PASS", f"{AP_IFACE} is in AP mode")

    wait_for_tor_bootstrap()

    if any(changed.values()) or binary_changed:
        log("PASS", "deployment finished with changes")
    else:
        log("PASS", "deployment finished; no changes were required")
    log("INFO", "run --verify, then connect a client and use the manual checklist")


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


def check_file_permissions(res: Results) -> None:
    expectations = [
        (HOSTAPD_CONF, 0o600, "root", "root"),
        (DNSMASQ_CONF, 0o644, "root", "root"),
        (NM_CONF, 0o644, "root", "root"),
        (WLAN0_SERVICE, 0o644, "root", "root"),
        (SYSCTL_CONF, 0o644, "root", "root"),
        (NFT_TABLE, 0o644, "root", "root"),
        (NFTABLES_CONF, 0o644, "root", "root"),
        (TOR_CONF, 0o640, "root", TOR_USER),
        (APPARMOR_LOCAL, 0o644, "root", "root"),
        (INSTALLED_BINARY, 0o755, "root", "root"),
    ]
    for path, mode, owner, group in expectations:
        if not path.exists():
            res.fail(f"missing managed file: {path}")
            continue
        current = path.stat()
        current_mode = stat.S_IMODE(current.st_mode)
        try:
            uid = pwd.getpwnam(owner).pw_uid
            gid = grp.getgrnam(group).gr_gid
        except KeyError:
            res.fail(f"cannot resolve owner/group for {path}")
            continue
        if current_mode != mode or current.st_uid != uid or current.st_gid != gid:
            res.fail(
                f"{path} has mode {current_mode:04o} {current.st_uid}:{current.st_gid}; "
                f"expected {mode:04o} {owner}:{group}"
            )
        else:
            res.ok(f"{path} permissions are correct")


def check_configs(res: Results) -> None:
    checks = [
        (
            [
                "dnsmasq",
                "--test",
                "--conf-dir=/etc/dnsmasq.d,.dpkg-dist,.dpkg-old,.dpkg-new",
            ],
            "dnsmasq",
        ),
        (["nft", "-c", "-f", str(NFTABLES_CONF)], "nftables"),
        (
            [
                "tor",
                "--defaults-torrc",
                str(TOR_DEFAULTS),
                "--verify-config",
                "-f",
                str(TORRC),
            ],
            "Tor",
        ),
    ]
    for cmd, label in checks:
        cp = run(cmd, check=False, timeout=60)
        if cp.returncode == 0:
            res.ok(f"{label} configuration check passed")
        else:
            detail = (cp.stderr or cp.stdout or "").strip()
            res.fail(
                f"{label} configuration check failed"
                + (f": {redact_text(detail)}" if detail else "")
            )

    ok, detail = hostapd_config_check(HOSTAPD_CONF)
    if ok:
        res.ok("hostapd configuration check passed")
    else:
        res.fail(
            "hostapd configuration check failed"
            + (f": {redact_text(detail)}" if detail else "")
        )


def check_services(res: Results) -> None:
    if unit_will_start("tor.service"):
        res.ok("tor.service is enabled (starts tor@default at boot)")
    else:
        res.fail("tor.service is not enabled")
    for unit in SERVICE_UNITS:
        if not unit_active(unit):
            res.fail(f"{unit} is not active")
        elif not unit_will_start(unit):
            res.fail(f"{unit} is not enabled")
        else:
            res.ok(f"{unit} is active and will start at boot")


def check_sysctl_state(res: Results) -> None:
    try:
        forward = read_text(Path("/proc/sys/net/ipv4/ip_forward")).strip()
    except OSError:
        forward = ""
    if forward == "0":
        res.ok("net.ipv4.ip_forward=0")
    else:
        res.fail(f"net.ipv4.ip_forward={forward!r}; expected 0")

    ipv6_path = Path(f"/proc/sys/net/ipv6/conf/{AP_IFACE}/disable_ipv6")
    try:
        ipv6 = read_text(ipv6_path).strip()
    except OSError:
        ipv6 = ""
    if ipv6 == "1":
        res.ok(f"IPv6 is disabled on {AP_IFACE}")
    else:
        res.fail(f"IPv6 is not disabled on {AP_IFACE} (disable_ipv6={ipv6!r})")


def check_ap_state(res: Results) -> None:
    cp = run(["iw", "dev", AP_IFACE, "info"], check=False)
    if cp.returncode != 0:
        res.fail(f"cannot read 'iw dev {AP_IFACE} info'")
    else:
        text = cp.stdout
        if re.search(r"^\s*type\s+AP\s*$", text, re.MULTILINE):
            res.ok(f"{AP_IFACE} is in AP mode")
        else:
            res.fail(f"{AP_IFACE} is not in AP mode")
        if re.search(rf"^\s*ssid\s+{re.escape(SSID)}\s*$", text, re.MULTILINE):
            res.ok(f"AP SSID is {SSID}")
        else:
            res.fail(f"AP SSID is not {SSID}")
        channel_match = re.search(r"^\s*channel\s+(\d+)", text, re.MULTILINE)
        if channel_match and int(channel_match.group(1)) == CHANNEL:
            res.ok(f"AP channel is {CHANNEL}")
        else:
            res.fail(f"AP channel is not {CHANNEL}")
        if "width: 20 MHz" in text:
            res.ok("AP channel width is 20 MHz")
        else:
            res.warn("AP channel width is not reported as 20 MHz")

    cp = run(["ip", "-4", "addr", "show", "dev", AP_IFACE], check=False)
    if cp.returncode == 0 and re.search(
        rf"inet\s+{re.escape(AP_IP)}/{AP_PREFIX}\b", cp.stdout
    ):
        res.ok(f"{AP_IFACE} has address {AP_IP}/{AP_PREFIX}")
    else:
        res.fail(f"{AP_IFACE} does not have address {AP_IP}/{AP_PREFIX}")


def check_listeners(res: Results) -> None:
    cp = run(["ss", "-H", "-lntup"], check=False)
    if cp.returncode != 0:
        res.fail("cannot inspect listening ports")
        return
    found: Dict[int, str] = {}
    for line in cp.stdout.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        local = fields[4]
        if ":" not in local:
            continue
        port_text = local.rsplit(":", 1)[1]
        if not port_text.isdigit():
            continue
        port = int(port_text)
        if port not in WATCHED_PORTS:
            continue
        match = re.search(r'users:\(\("([^"]+)"', line)
        found.setdefault(port, match.group(1) if match else "unknown")
    for port, allowed in WATCHED_PORTS.items():
        process = found.get(port)
        if process is None:
            res.fail(f"nothing is listening on port {port}")
        elif process not in allowed:
            res.fail(f"port {port} is held by {process}, expected {sorted(allowed)}")
        else:
            res.ok(f"port {port} is served by {process}")


def check_nftables(res: Results) -> None:
    cp = run(["nft", "list", "table", "inet", "tor_gateway"], check=False)
    if cp.returncode != 0:
        res.fail("nftables table 'inet tor_gateway' is missing")
        return
    ruleset = cp.stdout
    res.ok("nftables table 'inet tor_gateway' exists")

    if re.search(r"\b(masquerade|snat)\b", ruleset):
        res.fail("nftables ruleset contains NAT/masquerade")
    else:
        res.ok("nftables ruleset contains no NAT/masquerade")

    if re.search(
        rf'iifname\s+"{re.escape(UPLINK_IFACE)}"\s+tcp\s+dport\s+9040.*drop',
        ruleset,
    ):
        res.ok("TransPort 9040 is explicitly dropped on the uplink")
    else:
        res.fail("missing explicit TransPort 9040 drop on the uplink")

    for chain in ("input", "forward"):
        match = re.search(
            rf"chain\s+{chain}\s*\{{(.*?)\n\s*\}}", ruleset, re.DOTALL
        )
        if match and "policy drop" in match.group(1):
            res.ok(f"nftables {chain} chain has policy drop")
        else:
            res.fail(f"nftables {chain} chain does not have policy drop")

    # Blocking must live in a filter-type prerouting chain: rules in a nat-type
    # chain are only guaranteed to run for conntrack-new traffic.
    filter_match = re.search(
        r"chain\s+prerouting_filter\s*\{(.*?)\n\s*\}", ruleset, re.DOTALL
    )
    if not filter_match:
        res.fail("nftables has no filter-type prerouting chain")
    elif "type filter hook prerouting priority mangle" not in filter_match.group(1):
        res.fail("nftables prerouting_filter is not a filter chain at mangle priority")
    else:
        res.ok("nftables blocking runs in a filter chain before NAT")
        body = filter_match.group(1)
        for needle, label in (
            ("counter name \"private_drop\"", "private destinations"),
            ("counter name \"udp_drop\"", "UDP"),
            ("counter name \"icmp_drop\"", "ICMP"),
            ("counter name \"ipv6_drop\"", "IPv6"),
        ):
            if needle in body:
                res.ok(f"nftables drops {label} in the filter chain")
            else:
                res.fail(f"nftables does not drop {label} in the filter chain")

    nat_match = re.search(
        r"chain\s+prerouting\s*\{(.*?)\n\s*\}", ruleset, re.DOTALL
    )
    if not nat_match or "type nat hook prerouting" not in nat_match.group(1):
        res.fail("nftables has no nat-type prerouting chain")
    else:
        nat_body = nat_match.group(1)
        if "drop" in nat_body:
            res.fail("nftables nat chain contains drop rules; move them to the filter chain")
        else:
            res.ok("nftables nat chain only redirects")

    counter_names = [
        "dns_redirect",
        "tcp_redirect",
        "udp_drop",
        "icmp_drop",
        "ipv6_drop",
        "private_drop",
        "input_drop",
        "forward_drop",
        "tor_lan_drop",
    ]
    missing = [
        name for name in counter_names if not re.search(rf"counter\s+{name}\b", ruleset)
    ]
    if missing:
        res.fail("missing nftables counters: " + ", ".join(missing))
    else:
        res.ok("nftables counters are present")


def check_tor_state(res: Results) -> None:
    if not TOR_CONF.exists():
        res.fail(f"missing Tor drop-in: {TOR_CONF}")
        return
    text = read_text(TOR_CONF)
    required = [
        "SocksPort 127.0.0.1:9050",
        "DNSPort 127.0.0.1:5353",
        "TransPort 0.0.0.0:9040",
        "UseBridges 1",
        f"ClientTransportPlugin webtunnel exec {INSTALLED_BINARY}",
    ]
    missing = [line for line in required if line not in text]
    if missing:
        res.fail("Tor drop-in is missing required directives")
    else:
        res.ok("Tor drop-in has the required ports and WebTunnel plugin")

    bridge_count = len(re.findall(r"^Bridge\s+", text, re.MULTILINE))
    local_count = 0
    if BRIDGE_FILE.exists():
        seen: set = set()
        for raw in read_text(BRIDGE_FILE).splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line in seen:
                continue
            valid, _ = validate_bridge_line(line)
            if valid:
                seen.add(line)
        local_count = len(seen)
    if bridge_count == 0:
        res.fail("Tor drop-in contains no Bridge directives")
    elif local_count and bridge_count != local_count:
        res.fail(
            f"Tor drop-in has {bridge_count} Bridge directives; "
            f"bridge file has {local_count} unique lines"
        )
    else:
        res.ok(f"Tor drop-in has {bridge_count} Bridge directive(s)")

    if f"%include {TOR_CONF}" in read_text(TORRC):
        res.ok("/etc/tor/torrc includes the managed drop-in")
    else:
        res.fail("/etc/tor/torrc does not include the managed drop-in")

    if INSTALLED_BINARY.exists():
        expected = parse_sha256_file(BINARY_SHA256_FILE)
        if expected and sha256_file(INSTALLED_BINARY) == expected:
            res.ok("installed WebTunnel client matches the shipped SHA256")
        elif expected:
            res.fail("installed WebTunnel client SHA256 mismatch")
    else:
        res.fail(f"missing installed WebTunnel client: {INSTALLED_BINARY}")

    cp = run(["pgrep", "-f", "webtunnel-client"], check=False)
    if cp.returncode == 0 and cp.stdout.strip():
        res.ok("webtunnel-client process is running")
    else:
        res.fail("webtunnel-client process is not running")

    ok, detail = tor_bootstrapped()
    if ok:
        res.ok(detail)
    else:
        res.fail(f"Tor bootstrap failed: {detail}")


def check_egress(res: Results) -> None:
    cp = run(
        [
            "curl",
            "-fsS",
            "--max-time",
            "45",
            "--socks5-hostname",
            "127.0.0.1:9050",
            "https://check.torproject.org/api/ip",
        ],
        check=False,
        timeout=60,
    )
    if cp.returncode != 0:
        detail = (cp.stderr or cp.stdout or "").strip()
        res.fail(
            "Tor SOCKS egress check failed"
            + (f": {redact_text(detail)}" if detail else "")
        )
        return
    try:
        payload = json.loads(cp.stdout)
    except json.JSONDecodeError:
        res.fail("Tor SOCKS egress returned non-JSON output")
        return
    if str(payload.get("IsTor", "")).lower() == "true":
        res.ok("Tor SOCKS egress reports IsTor=true")
    else:
        res.fail("Tor SOCKS egress does not report IsTor=true")


def dns_query(server: str, name: str, timeout: float = 5.0) -> Tuple[bool, str]:
    transaction_id = int.from_bytes(os.urandom(2), "big")
    flags = 0x0100  # recursion desired
    qname = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in name.rstrip(".").split(".")
    ) + b"\x00"
    packet = (
        struct.pack("!HHHHHH", transaction_id, flags, 1, 0, 0, 0)
        + qname
        + struct.pack("!HH", 1, 1)
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server, 53))
        data, _ = sock.recvfrom(2048)
    except OSError as exc:
        return False, str(exc)
    finally:
        sock.close()
    if len(data) < 12:
        return False, "short DNS response"
    response_id, response_flags, _qd, answers, _ns, _ar = struct.unpack(
        "!HHHHHH", data[:12]
    )
    if response_id != transaction_id:
        return False, "DNS transaction id mismatch"
    rcode = response_flags & 0x000F
    if rcode != 0:
        return False, f"DNS rcode {rcode}"
    if answers < 1:
        return False, "DNS response has no answers"
    return True, f"{answers} answer(s)"


def check_dns(res: Results) -> None:
    ok, detail = dns_query(AP_IP, "check.torproject.org")
    if ok:
        res.ok(f"DNS through {AP_IP} works ({detail})")
    else:
        res.fail(f"DNS through {AP_IP} failed: {detail}")


def check_dhcp_leases(res: Results) -> None:
    lease_file = Path("/var/lib/misc/dnsmasq.leases")
    if not lease_file.exists():
        res.warn(f"no DHCP lease file yet: {lease_file}")
        return
    leases = [
        line
        for line in read_text(lease_file).splitlines()
        if line.strip() and not line.startswith("#")
    ]
    if leases:
        res.ok(f"DHCP lease file contains {len(leases)} lease(s)")
    else:
        res.warn("DHCP lease file is empty; connect a client to test DHCP")


def check_host_integration(res: Results) -> None:
    for unit in ("wpa_supplicant.service", "wpa_supplicant@wlan0.service"):
        if unit_active(unit):
            res.fail(f"{unit} is active")
        else:
            res.ok(f"{unit} is not active")

    # wpa_supplicant is D-Bus activated by NetworkManager; a plain disable is
    # not enough, the unit must be masked.
    for unit in MASKED_UNITS:
        if not unit_exists(unit):
            continue
        cp = run(["systemctl", "is-enabled", unit], check=False)
        state = cp.stdout.strip()
        if state in ("masked", "masked-runtime"):
            res.ok(f"{unit} is masked")
        else:
            res.fail(f"{unit} is not masked (state {state!r})")

    cp = run(["pgrep", "-a", "wpa_supplicant"], check=False)
    if cp.returncode == 0 and cp.stdout.strip():
        res.fail("a wpa_supplicant process is running")
    else:
        res.ok("no wpa_supplicant process is running")

    for unit in ("docker.service", "docker.socket", "containerd.service"):
        if unit_active(unit):
            res.fail(f"{unit} is active")
        elif unit_enabled(unit):
            res.fail(f"{unit} is enabled")
        else:
            res.ok(f"{unit} is inactive and disabled")

    if unit_active("NetworkManager.service"):
        cp = run(
            ["nmcli", "-t", "-f", "DEVICE,STATE", "device", "status"],
            check=False,
        )
        states: Dict[str, str] = {}
        if cp.returncode == 0:
            for line in cp.stdout.splitlines():
                if ":" not in line:
                    continue
                device, state = line.split(":", 1)
                states[device] = state
        for iface in (AP_IFACE, f"p2p-dev-{AP_IFACE}"):
            state = states.get(iface)
            if state is None:
                # The P2P device is created by wpa_supplicant and may be
                # absent once the AP interface is unmanaged.
                if iface == AP_IFACE:
                    res.fail(f"NetworkManager does not list {iface}")
                else:
                    res.ok(f"NetworkManager does not manage {iface} (absent)")
            elif state == "unmanaged":
                res.ok(f"NetworkManager reports {iface} as unmanaged")
            else:
                res.fail(
                    f"NetworkManager reports {iface} state {state!r}; "
                    "expected 'unmanaged'"
                )
    else:
        res.warn("NetworkManager is not active; cannot verify unmanaged state")


def check_apparmor(res: Results) -> None:
    profile = Path("/etc/apparmor.d/system_tor")
    if not profile.exists():
        res.warn("system_tor AppArmor profile is not installed")
        return
    local_text = read_text(APPARMOR_LOCAL)
    if f"{INSTALLED_BINARY} Pix," in local_text:
        res.ok("AppArmor local rule allows webtunnel-client")
    else:
        res.fail("AppArmor local rule for webtunnel-client is missing")

    if not apparmor_enabled():
        res.warn(
            "AppArmor is disabled in the kernel; the system_tor profile cannot "
            "be enforced (the local webtunnel-client rule is still installed)"
        )
        return

    if command_path("aa-status"):
        cp = run(["aa-status"], check=False)
        if cp.returncode == 0 and "system_tor" in cp.stdout:
            res.ok("system_tor AppArmor profile is loaded")
        elif cp.returncode == 0:
            res.warn("system_tor AppArmor profile is not loaded")
        else:
            res.warn("cannot query AppArmor status")
    else:
        res.warn("'aa-status' is not installed; cannot confirm profile state")


def print_manual_checklist() -> None:
    print()
    print("Manual client checklist")
    print("-----------------------")
    print(f"1. Connect a client to Wi-Fi SSID '{SSID}' using the configured WPA2 password.")
    print("2. Confirm the client has an address in 10.42.0.10-10.42.0.200,")
    print(f"   gateway {AP_IP}, DNS {AP_IP}.")
    print("3. Open https://check.torproject.org/ and confirm the Tor success page.")
    print("4. Run 'ping 8.8.8.8' on the client; it must fail (ICMP is blocked).")
    print("5. Check IPv6 (for example https://test-ipv6.com/); it must not work.")
    print("6. Open http://192.168.1.1/ and http://192.168.1.130/; both must fail.")
    print("7. Confirm UDP/QUIC is blocked and applications fall back to TCP.")
    print()


def verify() -> int:
    res = Results()
    log("INFO", "verifying deployed Tor gateway")

    check_os(res)
    check_parameters(res)
    check_interfaces(res)
    check_wifi(res)
    load_bridges(res)
    check_binary(res)
    check_time(res, "verify")
    check_file_permissions(res)
    check_configs(res)
    check_services(res)
    check_sysctl_state(res)
    check_ap_state(res)
    check_listeners(res)
    check_nftables(res)
    check_tor_state(res)
    check_egress(res)
    check_dns(res)
    check_dhcp_leases(res)
    check_host_integration(res)
    check_apparmor(res)
    print_manual_checklist()

    return res.summary()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def check_preflight(mode: str) -> Tuple[Results, List[str]]:
    res = Results()
    check_root(res)
    check_os(res)
    check_parameters(res)
    check_interfaces(res)
    check_wifi(res, mode)
    bridges = load_bridges(res)
    check_binary(res)
    check_packages(res, mode)
    check_ports(res)
    check_time(res, mode)
    return res, bridges


def main(argv: Optional[Sequence[str]] = None) -> int:
    global DRY_RUN, CHECK_ONLY, VERIFY_ONLY, VERBOSE, UPLINK_IFACE

    if not os.environ.get("UPLINK_IFACE"):
        UPLINK_IFACE = _detect_uplink_iface()

    parser = argparse.ArgumentParser(
        description=(
            "Deploy and verify a Tor-only Wi-Fi gateway on an Orange Pi 4 Pro."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="run preflight checks only; do not modify the system",
    )
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="print planned file changes; do not modify the system",
    )
    mode.add_argument(
        "--verify",
        action="store_true",
        help="verify a deployed gateway and print the manual client checklist",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="print commands and details"
    )
    args = parser.parse_args(argv)

    CHECK_ONLY = args.check
    DRY_RUN = args.dry_run
    VERIFY_ONLY = args.verify
    VERBOSE = args.verbose

    try:
        if VERIFY_ONLY:
            return verify()

        mode_name = "check" if CHECK_ONLY else "dry-run" if DRY_RUN else "deploy"
        log("INFO", f"mode: {mode_name}")
        res, bridges = check_preflight(mode_name)
        exit_code = res.summary()
        if exit_code != 0:
            if mode_name == "deploy":
                log("FAIL", "preflight failed; no changes were made")
            return exit_code

        if CHECK_ONLY:
            log("PASS", "preflight completed without changes")
            return 0

        plan = build_plan(bridges)
        if DRY_RUN:
            log("INFO", "planned changes (no files were written)")
            for spec in plan:
                if isinstance(spec, FileSpec):
                    write_file_spec(spec)
                elif isinstance(spec, BlockSpec):
                    write_block_spec(spec)
            install_binary()
            apply_sysctl()
            reload_network_manager()
            apply_apparmor()
            disable_units()
            unblock_wifi()
            enable_services({}, False)
            log("PASS", "dry-run completed; no changes were made")
            return 0

        deploy(plan, bridges)
        return 0
    except DeployError as exc:
        log("FAIL", redact_text(str(exc)))
        return 1
    except KeyboardInterrupt:
        log("FAIL", "interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
