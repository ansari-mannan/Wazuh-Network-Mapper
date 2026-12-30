"""Where the crawl starts: the operator's seeds, and of the gateways in the
routing table only those that answer."""

import offline  # noqa: F401  (no test reaches the internet)
import asyncio
import unittest
from unittest import mock

from snmp_fakes import FakeSnmpClient
from test_cdp import L3_IPS, lab
from vulnmapper.network import crawl, seeds
from vulnmapper.network.config import Config
from vulnmapper.network.model import Credential

HOTSPOT = "10.222.119.45"
CORE = L3_IPS[0]
# the lab server: the phone hotspot on Wi-Fi beats the lab's own default route
LAB = f"""\
default via {CORE} dev eno1 proto static metric 1000
default via {HOTSPOT} dev wlp1s0 proto dhcp metric 100
10.222.119.0/24 dev wlp1s0 proto kernel scope link src 10.222.119.17 metric 100
172.20.0.0/16 via {CORE} dev eno1 proto static metric 100
"""


class Routes(unittest.TestCase):
    def table(self, ip="", netstat=""):
        for target, value in ((seeds, {"_run": lambda cmd, **_: {"ip": ip, "netstat": netstat}.get(cmd[0], "")}),
                              (seeds.platform, {"system": lambda: "Linux"}),
                              (seeds.shutil, {"which": lambda _: None})):
            patch = mock.patch.multiple(target, **value)
            patch.start()
            self.addCleanup(patch.stop)

    def crawl(self, client, explicit=()):
        cred = [Credential(version="v2c", index=1, community="x")]
        with mock.patch.object(crawl, "SnmpClient", lambda *a, **k: client):
            return asyncio.run(crawl.run(Config(credentials=cred, seeds=list(explicit))))


class TestCandidates(Routes):
    def test_default_gateways_by_metric_each_once(self):
        self.table(LAB)
        self.assertEqual(seeds.discover_seeds([]), [HOTSPOT, CORE])

    def test_gateways_of_routes_to_private_ranges_only(self):
        self.table("default via 192.0.2.1 dev eth0\n"
                   "10.9.0.0/16 via 192.0.2.2 dev eth0\n"
                   "172.31.0.0/16 via 192.0.2.3 dev eth0\n"
                   "192.168.7.0/24 via 192.0.2.4 dev eth0\n"
                   "172.32.0.0/16 via 192.0.2.5 dev eth0\n"
                   "8.8.8.8 via 192.0.2.6 dev eth0\n"
                   "172.20.0.0/16 dev eth1 scope link src 172.20.0.9\n"
                   "unreachable 10.0.0.0/8\n")
        self.assertEqual(seeds.discover_seeds([]),
                         ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"])

    def test_multipath_default(self):
        self.table("default proto static metric 100\n"
                   "\tnexthop via 192.0.2.1 dev eth0 weight 1\n"
                   "\tnexthop via 192.0.2.2 dev eth1 weight 1\n")
        self.assertEqual(seeds.discover_seeds([]), ["192.0.2.1", "192.0.2.2"])

    def test_netstat_with_short_destinations(self):
        self.table(netstat="Destination Gateway Flags Netif\n"
                           "default 192.0.2.1 UGSc en0\n"
                           "172.20/16 192.0.2.2 UGSc en1\n"
                           "10 link#4 UCS en2\n"
                           "8.8/16 192.0.2.3 UGSc en0\n")
        self.assertEqual(seeds.discover_seeds([]), ["192.0.2.1", "192.0.2.2"])

    def test_explicit_seeds_add_the_default_gateways_only(self):
        self.table("default via 192.0.2.1 dev eth0\n10.0.0.0/8 via 192.0.2.2 dev eth0\n")
        self.assertEqual(seeds.discover_seeds(["192.0.2.9"]), ["192.0.2.9", "192.0.2.1"])


class TestCrawl(Routes):
    def test_only_the_higher_metric_gateway_answers(self):
        self.table(LAB)
        doc = self.crawl(lab())
        self.assertEqual(doc["seeds"], [{"ip": HOTSPOT, "answered": False},
                                        {"ip": CORE, "answered": True}])
        self.assertEqual([w for w in doc["warnings"] if w["type"] == "seed_no_answer"],
                         [{"type": "seed_no_answer", "ip": HOTSPOT}])
        self.assertNotIn(HOTSPOT, [n["ip"] for n in doc["nodes"]])
        self.assertGreater(sum(n["pollable"] for n in doc["nodes"]), 1)

    def test_a_static_route_alone_starts_the_crawl(self):
        self.table(f"172.20.0.0/16 via {CORE} dev eno1\n")
        doc = self.crawl(lab())
        self.assertEqual(doc["seeds"], [{"ip": CORE, "answered": True}])
        self.assertTrue(any(n["pollable"] for n in doc["nodes"]))

    def test_no_answer_from_any(self):
        self.table(LAB)
        with self.assertLogs(level="ERROR"):
            doc = self.crawl(FakeSnmpClient({}))
        self.assertEqual(doc["nodes"], [])
        self.assertEqual(doc["warnings"], [{"type": "crawl_empty", "reason": "no device answered"},
                                           {"type": "seed_no_answer", "ip": HOTSPOT},
                                           {"type": "seed_no_answer", "ip": CORE}])

    def test_a_candidate_that_cannot_be_asked_does_not_stop_the_others(self):
        self.table(LAB)
        client = lab()
        ask = client.resolve_credential

        async def resolve(ip):
            if ip == HOTSPOT:
                raise OSError("no route to host")
            return await ask(ip)

        client.resolve_credential = resolve
        with self.assertLogs("discovery.crawler", level="WARNING"):
            doc = self.crawl(client)
        self.assertEqual([s["answered"] for s in doc["seeds"]], [False, True])
        self.assertTrue(any(n["pollable"] for n in doc["nodes"]))

    def test_explicit_seeds_are_crawled_as_before(self):
        self.table("")
        doc = self.crawl(lab(), [CORE, HOTSPOT])
        self.assertNotIn("seeds", doc)
        self.assertNotIn("seed_no_answer", [w["type"] for w in doc.get("warnings") or []])
        silent = next(n for n in doc["nodes"] if n["ip"] == HOTSPOT)
        self.assertFalse(silent["pollable"])

    def test_a_silent_gateway_beside_explicit_seeds_is_noted_not_drawn(self):
        self.table(f"default via {HOTSPOT} dev wlp1s0 metric 100\n")
        doc = self.crawl(lab(), [CORE])
        self.assertEqual(doc["seeds"], [{"ip": HOTSPOT, "answered": False}])
        self.assertIn({"type": "seed_no_answer", "ip": HOTSPOT}, doc["warnings"])
        self.assertNotIn(HOTSPOT, [n["ip"] for n in doc["nodes"]])
        self.assertTrue(any(n["pollable"] for n in doc["nodes"]))

    def test_a_gateway_that_answers_is_crawled_beside_a_silent_explicit_seed(self):
        self.table(LAB)
        doc = self.crawl(lab(), ["192.0.2.9"])
        self.assertEqual(doc["seeds"], [{"ip": HOTSPOT, "answered": False},
                                        {"ip": CORE, "answered": True}])
        ips = [n["ip"] for n in doc["nodes"]]
        self.assertIn("192.0.2.9", ips)     # the operator named it: drawn, as before
        self.assertNotIn(HOTSPOT, ips)
        self.assertTrue(any(n["pollable"] for n in doc["nodes"]))


if __name__ == "__main__":
    unittest.main()
