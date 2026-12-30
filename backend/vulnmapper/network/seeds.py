"""Where a crawl starts: the operator's ``--seed`` addresses, this host's
gateways and its own LLDP neighbours (when lldpd runs here).
"""

from __future__ import annotations

import ipaddress
import logging
import platform
import re
import shutil
import subprocess
from typing import Callable

log = logging.getLogger("discovery.seed")

_IPV4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

# Virtual adapters (VMware VMnet8, Hyper-V Default Switch, VirtualBox
# host-only, ...) have a NAT or host-only stub as their gateway, never the real
# router, so their gateways are not used as seeds.
_VIRTUAL_ADAPTER = re.compile(
    r"vmware|vmnet|virtualbox|vbox|host-only|hyper-v|vethernet|virtual ethernet|"
    r"loopback|bluetooth|npcap",
    re.IGNORECASE,
)


def _run(cmd: list[str], timeout: float = 5.0) -> str:
    """A command's stdout, or "" if it fails in any way."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.stdout or ""
    except (OSError, subprocess.SubprocessError) as exc:
        log.debug("seed helper %s failed: %s", cmd[0], exc)
        return ""


def _is_routable_gateway(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_unspecified or addr.is_loopback or addr.is_multicast)


# How each tool writes the default route's destination.
_DEFAULT = {"default", "0.0.0.0", "0.0.0.0/0", "0.0.0.0/0.0.0.0"}
_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _is_private(dest: str) -> bool:
    """Whether a route's destination is in a private range; BSD's netstat drops
    trailing zero octets ("172.20/16")."""
    octets = dest.split("/")[0].split(".")
    try:
        addr = ipaddress.ip_address(".".join(octets + ["0"] * (4 - len(octets))))
    except ValueError:
        return False
    return any(addr in net for net in _PRIVATE)


def _windows_routes() -> list[tuple[str, str]]:
    """``(destination, gateway)`` from Get-NetRoute by metric, each with its
    adapter's description so virtual adapters can be dropped; ``route print``
    (unfiltered) only when PowerShell is missing."""
    ps_cmd = (
        "Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Where-Object { $_.NextHop -ne '0.0.0.0' } | "
        "Sort-Object RouteMetric | ForEach-Object { "
        "$a = Get-NetAdapter -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue; "
        "Write-Output ($_.DestinationPrefix + '|' + $_.NextHop + '|' + $a.InterfaceDescription) }"
    )
    out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd])

    routes: list[tuple[str, str]] = []
    if out.strip():
        for line in out.splitlines():
            dest, _, rest = line.partition("|")
            gw, _, desc = (part.strip() for part in rest.partition("|"))
            if desc and _VIRTUAL_ADAPTER.search(desc):
                log.info("skipping virtual-adapter gateway %s (%s)", gw, desc)
                continue
            routes.append((dest.strip(), gw))
        return routes

    # `route print -4`: "<destination> <mask> <gateway> <interface> <metric>"
    for line in _run(["route", "print", "-4"]).splitlines():
        cols = line.split()
        if len(cols) >= 3:
            routes.append((f"{cols[0]}/{cols[1]}", cols[2]))
    return routes


def _unix_routes() -> list[tuple[str, str]]:
    """``(destination, gateway)`` by metric from Linux ``ip route show``, else
    in table order from the macOS/BSD ``netstat -rn``."""
    routes = []
    dest, metric = "", 0
    for line in _run(["ip", "-4", "route", "show"]).splitlines():
        words = line.split()
        if not words:
            continue
        if words[0] != "nexthop":  # a multipath route's gateways follow on lines of their own
            dest = words[0]
            found = re.search(r"\bmetric (\d+)", line)
            metric = int(found.group(1)) if found else 0
        if "via" in words[:-1]:    # "default via 192.168.1.1 dev eth0 metric 100"
            routes.append((metric, dest, words[words.index("via") + 1]))
    if routes:
        return [(dest, gw) for _, dest, gw in sorted(routes, key=lambda r: r[0])]
    lines = (line.split() for line in _run(["netstat", "-rn"]).splitlines())
    return [(cols[0], cols[1]) for cols in lines if len(cols) >= 2]


def _gateways(wanted: Callable[[str], bool]) -> list[str]:
    """The gateways of the routes whose destination is ``wanted``, each once."""
    routes = _windows_routes() if platform.system() == "Windows" else _unix_routes()
    return list(dict.fromkeys(gw for dest, gw in routes if wanted(dest) and _is_routable_gateway(gw)))


def default_gateways() -> list[str]:
    result = _gateways(_DEFAULT.__contains__)
    if result:
        log.info("default gateway seed(s): %s", ", ".join(result))
    else:
        log.info("no default gateway found in routing table")
    return result


def local_lldp_neighbors() -> list[str]:
    """Management addresses of this host's own LLDP neighbours, read from
    ``lldpctl -f keyvalue`` lines such as ``lldp.eth0.chassis.mgmt-ip=172.20.99.4``.
    Empty where lldpd is not installed (Windows, most desktops)."""
    tool = shutil.which("lldpctl") or shutil.which("lldpcli")
    if not tool:
        return []
    if tool.endswith("lldpcli"):
        out = _run([tool, "-f", "keyvalue", "show", "neighbors"])
    else:
        out = _run([tool, "-f", "keyvalue"])

    ips: list[str] = []
    for line in out.splitlines():
        if "chassis.mgmt-ip=" in line:
            match = _IPV4.search(line.split("=", 1)[1].strip())
            if match and _is_routable_gateway(match.group(1)):
                ips.append(match.group(1))
    result = list(dict.fromkeys(ips))
    if result:
        log.info("local LLDP neighbor seed(s): %s", ", ".join(result))
    return result


def discover_seeds(explicit: list[str] | None = None) -> list[str]:
    """The operator's seeds, the default gateways and the LLDP neighbours; with
    no operator's seed, the gateways of routes to private ranges too."""
    seeds = [ip for ip in explicit or [] if ip]
    private = [] if seeds else _gateways(_is_private)
    seeds += default_gateways() + private + local_lldp_neighbors()
    return list(dict.fromkeys(seeds))
