"""The scan from start to finish: Wazuh endpoints and the network crawl, then
assembly and each optional stage in turn, writing graph.json (stdout or -o),
vulnerabilities.json and attack_paths.json. Log lines go to stderr only, and
a stage that fails for one host or device never fails the scan; an optional
stage that crashes outright is recorded as failed (metadata.stages, and a
stage_failed warning) and the scan goes on without it.
"""

from __future__ import annotations

import argparse
import io
import json
import logging
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Callable, Optional

from . import attackpaths, hosts, vulnfile
from .assemble import assemble
from .checklist.stage import run_checklist
from .common import StageResult, plural, setup_logging, write_json_atomic
from .devicecves.stage import run_device_cves
from .devicecves.vectors import run_cve_vectors
from .network.document import CRAWL_EMPTY
from .scoring.stage import run_ovss
from .servicescan.stage import nmap_hosts, run_service_scan

log = logging.getLogger("vulnmapper.pipeline")

# Independent stages run side by side (False: one after another, as the
# equality test compares).
CONCURRENT = True


class ScanContext:
    """One run of the pipeline, as every stage sees it: the options, the graph
    as it is built, the CVE catalogue and vulnerabilities.json entries the
    stages add to, and the services they share (one NVD client and cache for
    the whole scan, and the stand-ins tests pass for the network)."""

    def __init__(self, args: argparse.Namespace, *, nvd_transport=None, clock=None,
                 resolver=None, snmp_client=None, nmap_runner=None,
                 threat_transport=None, server_inventory=None, osv_transport=None) -> None:
        self.args = args
        # the Wazuh server's (os, packages); a live collect sets it
        self.server_inventory = server_inventory
        self.osv_transport = osv_transport
        self.resolver = resolver
        self.snmp_client = snmp_client
        self.nmap_runner = nmap_runner
        self._nvd_transport = nvd_transport
        self._clock = clock
        self._nvd: Optional[tuple] = None
        self.threat_transport = threat_transport
        # built by the OVSS stage, used again by the attack path stage
        self.engine = None
        self._records = None

        self.endpoints: list[dict] = []
        self.network_doc: dict = {"nodes": [], "edges": []}
        self.document: dict = {}
        # vulnerabilities.json's shared CVE text (None until something adds to
        # it) and the per-node entries of everything that is not an agent
        self.cves: Optional[dict] = None
        self.device_entries: dict = {}
        self.score_warnings: list = []
        self.stages: list = []

        # Durations come from the monotonic clock (immune to wall-clock jumps);
        # a stage that did not run keeps null, which is not "ran instantly".
        self.timing: dict = {
            "endpoint_collect_s": None,
            "endpoint_score_s": None,
            "network_crawl_s": None,
            "assemble_s": None,
            "device_cves_s": None,
            "total_s": None,
            "started_at": None,
            "finished_at": None,
        }

        beside_graph = args.output
        self.vulns_path = args.vulns_out or (vulnfile.default_path(beside_graph)
                                             if beside_graph else None)
        self.paths_out = args.paths_out or (attackpaths.default_path(beside_graph)
                                            if beside_graph else None)
        self.placements_path = args.placements or (placements_path(beside_graph)
                                                   if beside_graph else None)
        self.targets_path = args.targets or (attackpaths.targets_path(beside_graph)
                                             if beside_graph else None)

    @property
    def clock(self):
        from .devicecves.nvd import SystemClock

        if self._clock is None:
            self._clock = SystemClock()
        return self._clock

    def nvd_cache_path(self) -> Optional[str]:
        from .devicecves.cache import default_path

        return self.args.nvd_cache or (default_path(self.vulns_path) if self.vulns_path else None)

    def cache_folder(self) -> Optional[str]:
        """Where the threat feeds and CVE records are cached: beside nvd-cache.json."""
        path = self.nvd_cache_path()
        return os.path.dirname(os.path.abspath(path)) if path else None

    def nvd(self) -> tuple:
        """The scan's ``(NvdClient, Cache)``, made on first use: both NVD stages
        and the service scan share one request spacing and one time budget."""
        if self._nvd is None:
            from .devicecves.cache import Cache
            from .devicecves.nvd import NvdClient
            from .devicecves.stage import DEFAULT_BUDGET_S

            self._nvd = (NvdClient(transport=self._nvd_transport, clock=self.clock,
                                   budget_s=self.args.nvd_budget or DEFAULT_BUDGET_S),
                         Cache(self.nvd_cache_path(), self.clock))
        return self._nvd

    def records(self):
        """The scan's CVE records (cve-records.json), made on first use."""
        if self._records is None:
            from .scoring.stage import cve_records

            self._records = cve_records(self.cache_folder(), self.clock, self.threat_transport)
        return self._records

    def prefetch_records(self) -> None:
        """Start fetching the records of every CVE known so far, in the background."""
        from .scoring.stage import fetch_order

        ids = set(self.cves or {}) | {r["cve"] for e in self.endpoints
                                      for r in e.get("top_cves") or [] if r.get("cve")}
        if ids:
            self.records().prefetch(fetch_order(ids, self.cves or {}))

    def nvd_tally(self, stage: str, before: tuple) -> tuple:
        """Log and return the cache's tally (:meth:`Cache.tally`) since ``before``."""
        tally = tuple(a - b for a, b in zip(self.nvd()[1].tally(), before))
        hits, misses, expired, empty, failed = tally
        log.info("NVD cache, %s: %d hit(s) (%d empty), %d miss(es) (%d not cached, %d expired), "
                 "%d failed", stage, hits, empty, misses + expired, misses, expired, failed)
        return tally

    def add_findings(self, result: StageResult) -> None:
        """A CVE stage's rows join the catalogue, its entries vulnerabilities.json."""
        from .endpoints import merge_catalogue

        self.cves = dict(self.cves or {})
        for rows in result.rows.values():
            merge_catalogue(self.cves, rows)
        self.device_entries.update(result.entries)

    def record(self, name: str, seconds: Optional[float], note: Optional[str],
               ran: bool = True, failed: bool = False) -> None:
        """One line of ``metadata.stages``."""
        self.stages.append({"name": name,
                            "status": "failed" if failed else "ran" if ran else "skipped",
                            "seconds": None if seconds is None else round(seconds, 1),
                            "note": note})

    def assemble(self) -> None:
        """``document`` from the endpoints and the crawl, with what the crawl
        says about itself in the metadata."""
        warnings = list(self.network_doc.get("warnings") or [])
        placements = load_placements(self.placements_path, warnings)
        self.document = assemble(self.endpoints, self.network_doc,
                                 _previous_graph(self.args.previous_graph), placements)
        metadata = self.document["metadata"]
        metadata["warnings"].extend(warnings)
        # snmp: which credential each device answered; seeds: the gateways
        # tried besides --seed, and which answered (live crawls)
        metadata.update({k: self.network_doc[k] for k in ("snmp", "seeds") if k in self.network_doc})

    def vulnerabilities(self, scan_time: Optional[str]) -> dict:
        """vulnerabilities.json as it stands."""
        return vulnfile.build_document(self.endpoints, self.cves, scan_time,
                                       devices=self.device_entries)


def _begin(label: str) -> float:
    """Announce a stage and start its clock. The dashboard follows a running
    scan by the last ``stage: <label>`` line on stderr, so keep the form."""
    log.info("stage: %s", label)
    return time.monotonic()


def build_parser() -> argparse.ArgumentParser:
    """The scan's options. Credentials never come from here except the SNMP
    community: live stages read ``WAZUH_*``, ``INDEXER_*``, ``SNMP_*`` and the
    optional ``NVD_API_KEY`` from the environment (backend/.env.example)."""
    parser = argparse.ArgumentParser(
        prog="vulnmapper",
        description="Unify Wazuh endpoints + SNMP/LLDP network discovery into one "
                    "{nodes, edges, metadata} graph document on stdout.",
    )
    parser.add_argument("--scored", metavar="PATH",
                        help="use an existing scored endpoints JSON instead of "
                             "running the live collect + score stages.")
    parser.add_argument("--network", metavar="PATH",
                        help="use an existing network topology JSON instead of "
                             "running the live crawl.")
    parser.add_argument("--no-endpoints", action="store_true",
                        help="build a network-only graph (no Wazuh endpoints).")
    parser.add_argument("--no-network", action="store_true",
                        help="build an endpoints-only graph (no network crawl).")
    # Live-crawl credentials (mirrors the network CLI; ignored with --network).
    parser.add_argument("--community", action="append", metavar="STRING",
                        help="SNMPv2c community to try for the live crawl (repeatable).")
    parser.add_argument("--seed", action="append", metavar="IP",
                        help="explicit seed device IP for the live crawl (repeatable).")
    parser.add_argument("--previous-graph", metavar="PATH",
                        help="the graph this scan replaces; a port that was up there and is "
                             "down now shows as link lost. Missing or unreadable means none.")
    parser.add_argument("-o", "--output", metavar="PATH",
                        help="write the graph JSON to PATH (UTF-8) instead of stdout.")
    parser.add_argument("--vulns-out", metavar="PATH",
                        help="write every CVE finding to PATH (default: "
                             "vulnerabilities.json next to -o; skipped when the "
                             "graph goes to stdout).")
    parser.add_argument("--no-device-cves", action="store_true",
                        help="skip the device vulnerability stage (no NVD lookups); "
                             "device nodes are emitted as before.")
    parser.add_argument("--no-cve-vectors", action="store_true",
                        help="skip the CVE vector stage (NVD lookups by CVE id); nodes, "
                             "top_cves and the CVE catalogue are emitted as before.")
    parser.add_argument("--nvd-cache", metavar="PATH",
                        help="NVD answer cache (default: nvd-cache.json beside the "
                             "vulnerabilities file, or beside -o).")
    parser.add_argument("--nvd-budget", type=float, default=None, metavar="SECONDS",
                        help="time budget for the NVD lookups of one scan (default 180).")
    parser.add_argument("--no-checklist", action="store_true",
                        help="skip the device configuration checks (no extra SNMP reads); "
                             "device nodes are emitted as before.")
    parser.add_argument("--check-default-communities", action="store_true",
                        help="also test whether devices answer the factory SNMP names "
                             "public and private (two read-only requests per device; the "
                             "network may log them as failed logins). Off by default.")
    parser.add_argument("--check-management-ports", action="store_true",
                        help="on devices that do not list their TCP listeners over SNMP, "
                             "open one connection to TCP 23 (telnet) and 80 (HTTP) and close "
                             "it at once; no data is sent. Off by default.")
    parser.add_argument("--nmap-unmanaged", action="store_true",
                        help="service-scan (nmap -sV) the unmanaged hosts the scan discovered: "
                             "detect their open ports and service versions, then look those up in "
                             "NVD for potential CVEs. This actively connects to and probes those "
                             "hosts; never managed hosts or network devices. Off by default.")
    parser.add_argument("--fresh-service-scan", action="store_true",
                        help="nmap every eligible host again, even one it answered for in the "
                             "last 24 hours (default: reuse that answer from nmap-cache.json "
                             "beside the graph).")
    parser.add_argument("--nmap-hosts-cap", type=int, default=None, metavar="N",
                        help="most unmanaged hosts to service-scan per run (default 256); the rest "
                             "are left for the next scan.")
    parser.add_argument("--nmap-budget", type=float, default=None, metavar="SECONDS",
                        help="time budget for the whole service scan (default 300).")
    parser.add_argument("--skip-wifi-clients", action="store_true",
                        help="poll and draw access points without reading their client tables: "
                             "no Wi-Fi client is in the graph, nor in the attack paths. Off by "
                             "default.")
    parser.add_argument("--no-attack-paths", action="store_true",
                        help="skip the exposure-path stage (no attack_paths.json); reads no "
                             "network and leaves the graph as before.")
    parser.add_argument("--targets", metavar="PATH",
                        help="important assets for the exposure-path stage (default: "
                             "targets.json beside -o; absent means no targets).")
    parser.add_argument("--placements", metavar="PATH",
                        help="hosts the owner placed behind another node, a NAT firewall say "
                             "(default: placements.json beside -o; absent means none).")
    parser.add_argument("--paths-out", metavar="PATH",
                        help="write the exposure paths to PATH (default: attack_paths.json "
                             "beside -o; skipped when the graph goes to stdout).")
    parser.add_argument("--records-in-background", action="store_true",
                        help="score with the CVE records fetched within 5 s of the OVSS stage, "
                             "write the outputs (closing stdout), then let the rest of the "
                             "fetch finish and log how many new records came (the dashboard "
                             "then rescores). Default: wait for the fetch.")
    parser.add_argument("--no-name-lookup", action="store_true",
                        help="do not ask the system resolver for the reverse DNS name of "
                             "hosts that have an address and no name.")
    parser.add_argument("--probe-unmanaged-snmp", action="store_true",
                        help="ask each host without a Wazuh agent (at most 256) for its SNMP "
                             "system group with the scan's own credentials, never the factory "
                             "names. This sends the credentials to machines nobody has "
                             "verified. Off by default.")
    return parser


def _read_endpoints(scan: ScanContext) -> None:
    """The Wazuh endpoints: collected and scored live, or read from ``--scored``.

    A ``--scored`` file is either the old shape (a plain list of endpoints,
    with no full findings) or ``{"endpoints": [...], "cves": {...},
    "warnings": [...]}``.
    """
    args = scan.args
    if args.no_endpoints:
        pass
    elif args.scored:
        with open(args.scored) as f:
            doc = json.load(f)
        if isinstance(doc, list):
            scan.endpoints = doc
        else:
            scan.cves = doc.get("cves")
            scan.score_warnings = doc.get("warnings") or []
            scan.endpoints = doc.get("endpoints") or []
    else:
        from .endpoints import WazuhSource

        source = WazuhSource()
        t0 = _begin("Collecting endpoints from the Wazuh Manager API")
        agents = source.collect()
        scan.timing["endpoint_collect_s"] = time.monotonic() - t0

        log.info("scoring %d endpoint(s) against the Wazuh Indexer ...", len(agents))
        t0 = _begin("Scoring endpoints against the Wazuh Indexer")
        scan.endpoints = source.score(agents)
        scan.timing["endpoint_score_s"] = time.monotonic() - t0
        scan.cves = source.cves
        scan.score_warnings = source.tls_warnings() + source.collect_warnings + source.warnings
        scan.server_inventory = scan.server_inventory or source.server_inventory

    collect_s = scan.timing["endpoint_collect_s"]
    scan.record("Wazuh endpoints", collect_s and collect_s + scan.timing["endpoint_score_s"],
                "off" if args.no_endpoints else
                plural(len(scan.endpoints), "endpoint") + (" (from a file)" if args.scored else ""),
                ran=not args.no_endpoints)


def _server_osv(scan: ScanContext) -> None:
    """The Wazuh server's own packages matched with OSV.dev, when Wazuh
    indexed none for it (vulnmapper.endpoints.osv); a line in metadata.stages
    only when it ran."""
    from .endpoints import osv

    if scan.server_inventory is None or osv.unscored_server(scan.endpoints) is None:
        return
    t0 = _begin("Matching the Wazuh server's packages with OSV.dev")
    result = osv.score_server(scan.endpoints, scan.score_warnings, scan.server_inventory,
                              osv.cache(scan.cache_folder(), scan.clock),
                              osv.OsvClient(scan.clock, scan.osv_transport), scan.clock,
                              scan.cves)
    scan.add_findings(result)
    scan.record(osv.STAGE, time.monotonic() - t0, result.note, ran=result.ran)


def _read_network(scan: ScanContext) -> None:
    """The network: the SNMP/LLDP crawl run live, or read from ``--network``."""
    args = scan.args
    if args.no_network:
        pass
    elif args.network:
        with open(args.network) as f:
            scan.network_doc = json.load(f)
    else:
        from .network.config import Config, load_credentials
        from .network.crawl import crawl_document

        checklist = not args.no_checklist
        cfg = Config(
            credentials=load_credentials(args.community),
            seeds=list(args.seed or []),
            checklist=checklist,
            check_default_communities=args.check_default_communities and checklist,
            check_management_ports=args.check_management_ports and checklist,
            skip_wifi_clients=args.skip_wifi_clients,
        )
        t0 = _begin("Crawling the network over SNMP/LLDP")
        scan.network_doc = crawl_document(cfg)
        scan.timing["network_crawl_s"] = time.monotonic() - t0
    if args.skip_wifi_clients:
        # the assembler leaves the clients out too, whatever a --network file
        # or the switches' forwarding tables hold
        scan.network_doc["scope"] = {"wifi_clients": False}

    devices = sum(1 for n in scan.network_doc.get("nodes") or [] if n.get("pollable"))
    empty = next((w for w in scan.network_doc.get("warnings") or []
                  if w.get("type") == CRAWL_EMPTY), None)
    # each device poll of a live crawl, slowest first, e.g. "core 6.2 s, sw1 4.1 s
    # (GETBULK failed, row at a time)"
    polls = sorted((scan.network_doc.get("poll_seconds") or {}).items(), key=lambda kv: -kv[1])
    fallback = set(scan.network_doc.get("bulk_fallback") or [])
    scan.record("Network crawl", scan.timing["network_crawl_s"],
                "off" if args.no_network else
                plural(devices, "device") + " polled" + (" (from a file)" if args.network else "")
                + (f" ({empty['reason']})" if empty else "")
                + ("; slowest polls: " + ", ".join(
                    f"{name} {s:.1f} s" + (" (GETBULK failed, row at a time)" if name in fallback else "")
                    for name, s in polls) if polls else ""),
                ran=not args.no_network)


# The graph warning for a placements.json that was ignored.
PLACEMENTS_INVALID = "placements_invalid"


def placements_path(graph_path: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(graph_path)), "placements.json")


def load_placements(path: Optional[str], warnings: list) -> Optional[dict]:
    """``{host: {through, name?}}`` from placements.json; None when there is no
    file, or (with a warning, logged and appended to ``warnings``) when it is
    not that shape, so a hand-edited file cannot fail every scan."""
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            placements = json.load(f)
    except (OSError, ValueError) as exc:
        log.warning("ignoring placements file %s: %s", path, exc)
        placements = None
    if isinstance(placements, dict) and all(
            isinstance(v, dict) and isinstance(v.get("through"), str) for v in placements.values()):
        return placements
    if placements is not None:
        log.warning("ignoring placements file %s: expected {id: {through: id, name?}}", path)
    warnings.append({"type": PLACEMENTS_INVALID})
    return None


def _previous_graph(path: Optional[str]) -> Optional[dict]:
    """The ``--previous-graph`` document, or None (the first scan has none)."""
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except FileNotFoundError:
        log.info("no previous graph at %s; no port history this scan", path)
        return None
    except (OSError, ValueError) as exc:
        log.warning("previous graph not read (%s); no port history this scan",
                    type(exc).__name__)
        return None
    return doc if isinstance(doc, dict) else None


def _attempt(scan: ScanContext, name: str, run: Callable[[ScanContext], StageResult],
             label: str, own_s: Optional[Callable[[], Optional[float]]] = None) -> tuple:
    """Run one optional stage: ``(result, None, seconds)``, or ``(None, error,
    seconds)`` when it crashed. ``own_s``: the stage's own work time, when part
    of it ran earlier beside other stages (None: the time measured here)."""
    t0 = _begin(label)

    def seconds() -> float:
        own = own_s() if own_s else None
        return time.monotonic() - t0 if own is None else own
    try:
        return run(scan), None, seconds()
    except Exception as exc:            # an optional stage never fails the scan
        log.exception("%s failed; the scan goes on without it", name)
        return None, exc, seconds()


def _timed(fn: Callable, *args) -> tuple:
    """``(fn(*args), seconds it took)``."""
    t0 = time.monotonic()
    return fn(*args), time.monotonic() - t0


def _run_stage(scan: ScanContext, name: str, run: Callable[[ScanContext], StageResult], *,
               skip: Optional[str], label: str, timing: str,
               metadata: Optional[str] = None, outcome=None,
               own_s: Optional[Callable[[], Optional[float]]] = None,
               alongside: Optional[str] = None) -> None:
    """Run one optional stage, or record why it did not run.

    ``skip`` is that reason ("off" for a stage the options turned off), None to
    run it. Its block goes in ``metadata.<metadata>`` and its warnings join the
    graph's; its time and note make its line in ``metadata.stages``.
    ``outcome``: the Future of an :func:`_attempt` already started beside other
    stages; it is recorded here, in the stage's place. ``own_s``: as for
    :func:`_attempt`. ``alongside``: the stage it ran beside, for its note.
    """
    if skip is not None:
        scan.record(name, None, skip, ran=False)
        return
    result, exc, scan.timing[timing] = (outcome.result() if outcome is not None
                                        else _attempt(scan, name, run, label, own_s))
    if exc is not None:
        error = type(exc).__name__
        scan.document["metadata"]["warnings"].append(
            {"type": "stage_failed", "stage": name, "error": error})
        scan.record(name, scan.timing[timing], f"failed ({error})", failed=True)
        return
    if metadata is not None:
        scan.document["metadata"][metadata] = result.block
    scan.document["metadata"]["warnings"].extend(result.warnings)
    note = result.note
    if alongside:
        note = f"{note or ''} (ran alongside {alongside})".lstrip()
    scan.record(name, scan.timing[timing], note, ran=result.ran)


def _off_unless(enabled: bool) -> Optional[str]:
    return None if enabled else "off"


class Pipeline:
    """The whole scan, from the Wazuh endpoints and the network crawl to
    graph.json, vulnerabilities.json and attack_paths.json.

    ``nvd_transport`` and ``clock`` replace the NVD HTTP layer and the clock
    (tests serve saved replies); ``threat_transport`` the downloads of the
    KEV and EPSS feeds and the CVE records; ``resolver`` replaces the reverse
    DNS lookup, ``snmp_client`` the SNMP client of the question to unmanaged
    hosts and ``nmap_runner`` nmap; ``server_inventory`` the Wazuh server's
    package list (a ``--scored`` run has none otherwise) and ``osv_transport``
    the OSV.dev calls.
    """

    def __init__(self, nvd_transport=None, clock=None, resolver=None,
                 snmp_client=None, nmap_runner=None, threat_transport=None,
                 server_inventory=None, osv_transport=None) -> None:
        self._services = dict(nvd_transport=nvd_transport, clock=clock, resolver=resolver,
                              snmp_client=snmp_client, nmap_runner=nmap_runner,
                              threat_transport=threat_transport,
                              server_inventory=server_inventory, osv_transport=osv_transport)

    def run(self, argv: Optional[list[str]] = None) -> int:
        setup_logging()
        args = build_parser().parse_args(argv)
        # before any thread starts, so the reason is the last line the plugin reads
        if not (args.no_network or args.network):
            from .network.config import load_credentials
            from .network.crawl import NO_CREDENTIAL
            if not load_credentials(args.community):
                raise SystemExit(NO_CREDENTIAL)
        scan = ScanContext(args, **self._services)
        started = time.monotonic()
        scan.timing["started_at"] = datetime.now(timezone.utc).isoformat()

        _read_endpoints(scan)
        _server_osv(scan)
        scan.prefetch_records()             # cve.org overlaps the crawl and the stages below
        _read_network(scan)
        t0 = time.monotonic()
        scan.assemble()
        scan.timing["assemble_s"] = time.monotonic() - t0

        _run_stage(scan, "SNMP question to unmanaged hosts", hosts.run_snmp_question,
                   skip=_off_unless(args.probe_unmanaged_snmp),
                   label="Asking unmanaged hosts over SNMP",
                   timing="snmp_question_s", metadata="snmp_question")
        # Reverse DNS (host names) and nmap itself run beside the device CVE
        # stage: each reads what the earlier stages left and writes nothing
        # another reads. Results are recorded, and nmap's applied, in the
        # sequential order, so the outputs are the same either way. Each
        # stage's time is its own work; the group's wall-clock time is
        # timing.alongside_device_cves_s.
        group_t0 = time.monotonic()
        device_cves = "Device CVEs (NVD)"
        beside = None if args.no_device_cves else "Device CVEs"
        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="stage") as pool:
            def early(fn, *fn_args):
                return pool.submit(fn, *fn_args) if CONCURRENT else None

            names_label = "Looking up host names"
            names = (early(_attempt, scan, "Reverse DNS names", hosts.run_name_lookup, names_label)
                     if not args.no_name_lookup else None)
            nmap = early(_timed, nmap_hosts, scan) if args.nmap_unmanaged else None
            _run_stage(scan, "Reverse DNS names", hosts.run_name_lookup,
                       skip=_off_unless(not args.no_name_lookup), label=names_label,
                       timing="name_lookup_s", metadata="name_lookup", outcome=names,
                       alongside=beside if names else None)
            _run_stage(scan, device_cves, run_device_cves,
                       skip=_off_unless(not args.no_device_cves),
                       label="Looking up device CVEs in NVD",
                       timing="device_cves_s", metadata="device_cves")
            scan.prefetch_records()
            # The service scan runs before the vector stage, so its CVEs flow
            # through it (vector fields, reachable_cve) and on to the attack paths.
            nmap_s: dict = {}

            def service_scan(s: ScanContext) -> StageResult:
                # nmap's own time beside the device CVEs, then applying what it found
                scanned, nmap_s["scan"] = nmap.result()
                t0 = time.monotonic()
                result = run_service_scan(s, scanned)
                nmap_s["total"] = nmap_s["scan"] + time.monotonic() - t0
                return result

            _run_stage(scan, "nmap service scan", service_scan if nmap else run_service_scan,
                       skip=_off_unless(args.nmap_unmanaged),
                       label="Service-scanning unmanaged hosts with nmap",
                       timing="nmap_s", metadata="nmap", own_s=lambda: nmap_s.get("total"),
                       alongside=beside if nmap else None)
        scan.timing["alongside_device_cves_s"] = time.monotonic() - group_t0
        scan.prefetch_records()
        _run_stage(scan, "CVE vectors (NVD)", run_cve_vectors,
                   skip=_off_unless(not args.no_cve_vectors),
                   label="Looking up CVE vectors in NVD",
                   timing="cve_vectors_s", metadata="cve_vectors")
        _run_stage(scan, "Configuration checks", run_checklist,
                   skip=_off_unless(not args.no_checklist),
                   label="Evaluating device configuration checks",
                   timing="checklist_s", metadata="checklist")
        # after every CVE stage, before the attack paths, which rank by its scores
        _run_stage(scan, "OVSS scoring", run_ovss, skip=None,
                   label="Scoring findings (OVSS)", timing="ovss_s", metadata="ovss")

        finished_at = datetime.now(timezone.utc)
        scan.timing["finished_at"] = finished_at.isoformat()
        scan.timing["total_s"] = time.monotonic() - started
        metadata = scan.document["metadata"]
        metadata["timing"] = scan.timing
        # scan_time means "finished at"; the per-stage breakdown is in timing
        metadata["scan_time"] = finished_at.isoformat()
        metadata["warnings"].extend(scan.score_warnings)

        # last, so attack_paths.json's source_scan names this graph's scan_time
        _run_stage(scan, "Attack paths", attackpaths.run_attack_paths,
                   skip=self._attack_paths_skip(scan), label="Computing attack paths",
                   timing="attack_paths_s")
        metadata["stages"] = scan.stages

        self._log_summary(scan.document)
        # vulnerabilities.json first: a reader of stdout may take the end of it
        # as "every output is written" (--records-in-background)
        self._write_vulnerabilities(scan)
        self.emit(scan.document, args.output)
        if args.records_in_background and not args.output:
            _close_stdout()
        if scan._records is not None:
            new = scan.records().finish()
            if args.records_in_background:
                # the dashboard reads this line to decide whether to rescore
                log.info("CVE records after the scan: %d new", new)
        return 0

    @staticmethod
    def _attack_paths_skip(scan: ScanContext) -> Optional[str]:
        if scan.args.no_attack_paths:
            return "off"
        if scan.paths_out is None:
            log.info("graph went to stdout and --paths-out was not given; "
                     "not writing %s", attackpaths.FILENAME)
            return "no output file given"
        if scan.engine is None:         # built by the OVSS stage
            return "OVSS failed"
        return None

    @staticmethod
    def _log_summary(document: dict) -> None:
        counts = document["metadata"]["counts"]
        log.info(
            "SUMMARY: %d node(s) (%d endpoints, %d devices), %d edge(s) "
            "(%d lldp, %d endpoint), %d unparented endpoint(s).",
            counts["nodes"], counts["endpoints"], counts["devices"],
            counts["lldp_edges"] + counts["endpoint_edges"],
            counts["lldp_edges"], counts["endpoint_edges"], counts["unparented_endpoints"],
        )

    def emit(self, document: dict, output_path: Optional[str]) -> None:
        text = json.dumps(document, indent=2)
        if output_path:
            with open(output_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text + "\n")
            log.info("wrote graph to %s", output_path)
        else:
            sys.stdout.write(text + "\n")
            sys.stdout.flush()

    @staticmethod
    def _write_vulnerabilities(scan: ScanContext) -> None:
        if scan.vulns_path:
            write_json_atomic(scan.vulns_path,
                                  scan.vulnerabilities(scan.document["metadata"]["scan_time"]))
            log.info("wrote vulnerabilities to %s", scan.vulns_path)
        else:
            log.info("graph went to stdout and --vulns-out was not given; "
                     "not writing %s", vulnfile.FILENAME)


def _close_stdout() -> None:
    """End stdout (the reader sees EOF) while the process goes on; fd 1 then
    points at the null device, so a stray write cannot fail."""
    sys.stdout.flush()
    try:
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, sys.stdout.fileno())
        os.close(null)
    except (OSError, ValueError, AttributeError, io.UnsupportedOperation):
        pass                            # not a real file (a test's buffer)


def run(argv: Optional[list[str]] = None) -> int:
    """``python -m vulnmapper``."""
    return Pipeline().run(argv)


if __name__ == "__main__":
    sys.exit(run())
