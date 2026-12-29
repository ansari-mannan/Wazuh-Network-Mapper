"""A node's ``os`` field: ``{name, version, platform, family}``. ``family`` is
one of windows, linux, macos, network, other or unknown (nothing told us). No I/O.
"""

from __future__ import annotations

import re
from typing import Optional

WINDOWS, LINUX, MACOS, NETWORK, OTHER, UNKNOWN = (
    "windows", "linux", "macos", "network", "other", "unknown")

# Wazuh's os.platform on Linux is the ID of /etc/os-release. A distribution
# missing here still counts when its name says "Linux".
_LINUX = re.compile(
    r"linux|ubuntu|debian|centos|rhel|red ?hat|fedora|suse|sles|sled|amzn|arch|manjaro|rocky|"
    r"raspbian|gentoo|kali|mint|slackware|\bol\b|\bpop\b|nixos|photon")
# CPE vendors whose operating systems run network equipment
_NETWORK_VENDORS = {"cisco", "juniper", "fortinet", "mikrotik", "arubanetworks", "arista", "h3c",
                    "huawei", "paloaltonetworks", "ubiquiti", "ui", "extremenetworks", "ruckuswireless"}


def os_info(name=None, version=None, platform=None, family=UNKNOWN) -> dict:
    return {"name": name or None, "version": version or None,
            "platform": platform or None, "family": family}


def agent_os(platform: Optional[str], name: Optional[str], version: Optional[str]) -> dict:
    """From a Wazuh agent's os.platform, os.name and os.version."""
    text = f"{platform or ''} {name or ''}".strip().lower()
    if not text:
        family = UNKNOWN
    elif "darwin" in text or "macos" in text or "mac os" in text:
        family = MACOS               # before Windows: "darwin" ends in "win"
    elif "windows" in text:
        family = WINDOWS
    else:
        family = LINUX if _LINUX.search(text) else OTHER
    return os_info(name, version, platform, family)


def cpe_os(open_ports: list) -> Optional[dict]:
    """From the first operating-system CPE among nmap's service results
    (``cpe:/o:vendor:product[:version]``); None when there is none."""
    for port in open_ports:
        for cpe in port.get("cpes") or []:
            parts = cpe.split(":")
            if len(parts) < 4 or parts[1] != "/o":
                continue
            vendor, product = parts[2], parts[3]
            if product.startswith("windows"):
                family = WINDOWS
            elif product.startswith(("mac_os", "macos")):
                family = MACOS
            elif vendor in _NETWORK_VENDORS:
                family = NETWORK
            else:
                family = LINUX if "linux" in product else OTHER
            return os_info(product.replace("_", " "), parts[4] if len(parts) > 4 else None,
                           vendor, family)
    return None
