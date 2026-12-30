"""Hosts behind NAT and hosts nothing places: the address the manager sees an
agent connect from, the owner's placements.json, the reasons, and the routes."""

import offline  # noqa: F401  (no test reaches the internet)
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from test_attackpaths import cve, dev, host, run
from vulnmapper.assemble import assemble
from vulnmapper.endpoints import normalize_agent
from vulnmapper.network.parse import parse_addresses
from vulnmapper.pipeline import Pipeline

SW, FW_MAC = "device:sw", "00:09:0f:aa:00:01"
FW = f"host:{FW_MAC}"
OUTSIDE = "172.20.10.21"        # the firewall as the lab sees it


def network():
    return {"edges": [], "nodes": [
        {"chassis_id": "sw", "ip": "172.20.99.4", "hostname": "HP-Switch", "status": "online",
         "pollable": True, "lldp_cap_enabled": "0x28", "addresses": ["172.20.99.4/24", "172.20.10.254/23"],
         "fdb": [{"mac": FW_MAC, "port": "Gi1/0/9", "vlan": 10}], "arp": {FW_MAC: OUTSIDE}}]}


def agent(agent_id="006", ip="192.168.10.10", **extra):
    return {"agent_id": agent_id, "hostname": f"pc-{agent_id}", "ip": ip, "mac": None,
            "status": "active", "top_cves": [], **extra}


def graph(*agents, placements=None, net=None):
    doc = assemble(list(agents), net or network(), placements=placements)
    return doc, {n["node_id"]: n for n in doc["nodes"]}


class TestConnectsFrom(unittest.TestCase):
    def test_only_a_registered_address_that_is_not_the_agents_own(self):
        def seen(registered):
            return normalize_agent({"id": "006", "ip": "192.168.10.10", "registerIP": registered},
                                   [], []).get("connects_from")
        self.assertEqual(seen(OUTSIDE), OUTSIDE)
        for other in ("any", None, "", "192.168.10.10", "172.20.10.0/24"):
            self.assertIsNone(seen(other), other)


class TestAutomatic(unittest.TestCase):
    def test_hung_off_the_node_it_connects_from(self):
        doc, nodes = graph(agent(connects_from=OUTSIDE))
        laptop = nodes["endpoint:006"]
        self.assertEqual(laptop["behind_nat"],
                         {"node_id": FW, "outside_ip": OUTSIDE, "manual": False})
        self.assertEqual(laptop["parent_id"], FW)
        self.assertNotIn("placement", laptop)
        edge = next(e for e in doc["edges"] if e["source"] == "endpoint:006")
        self.assertEqual((edge["type"], edge["target"]), ("nat", FW))
        self.assertNotIn("manual", edge)

    def test_a_devices_other_address_counts(self):
        _, nodes = graph(agent(connects_from="172.20.10.254"))
        self.assertEqual(nodes["endpoint:006"]["behind_nat"]["node_id"], SW)

    def test_the_switch_tables_win(self):
        net = network()
        net["nodes"][0]["fdb"].append({"mac": "00:09:0f:aa:00:02", "port": "Gi1/0/3", "vlan": 10})
        _, nodes = graph(agent(mac="00:09:0f:aa:00:02", connects_from=OUTSIDE), net=net)
        self.assertNotIn("behind_nat", nodes["endpoint:006"])
        self.assertEqual(nodes["endpoint:006"]["parent_id"], SW)

    def test_no_guess_without_exactly_one_owner(self):
        net = network()
        net["nodes"].append({**net["nodes"][0], "chassis_id": "sw2", "ip": OUTSIDE,
                             "fdb": [], "arp": {}, "addresses": []})
        for doc_net, address in ((net, OUTSIDE), (network(), "203.0.113.9")):
            _, nodes = graph(agent(connects_from=address), net=doc_net)
            self.assertEqual(nodes["endpoint:006"]["placement"], "unplaced")

    def test_two_hosts_cannot_be_behind_each_other(self):
        # both only guessed onto the switch by their /24
        _, nodes = graph(agent("001", "172.20.99.11", connects_from="172.20.99.12"),
                         agent("002", "172.20.99.12", connects_from="172.20.99.11"))
        self.assertEqual({nodes[f"endpoint:00{i}"]["parent_id"] for i in (1, 2)},
                         {SW, "endpoint:002"})


class TestManual(unittest.TestCase):
    def test_applied_and_marked(self):
        doc, nodes = graph(agent(), placements={"endpoint:006": {"through": FW, "name": "fw"}})
        self.assertEqual(nodes["endpoint:006"]["behind_nat"],
                         {"node_id": FW, "outside_ip": OUTSIDE, "manual": True})
        edge = next(e for e in doc["edges"] if e["source"] == "endpoint:006")
        self.assertEqual((edge["type"], edge["manual"]), ("nat", True))

    def test_unplaced_again_when_the_node_is_gone(self):
        _, nodes = graph(agent(), placements={"endpoint:006": {"through": "host:x", "name": "fw"}})
        laptop = nodes["endpoint:006"]
        self.assertEqual((laptop["placement"], laptop["parent_id"]), ("unplaced", None))
        self.assertEqual(laptop["placement_through"],
                         {"node_id": "host:x", "name": "fw", "state": "gone"})

    def test_one_waiting_on_another_and_a_ring(self):
        two = (agent("001", "192.168.10.1"), agent("002", "192.168.10.2"))
        _, nodes = graph(*two, placements={"endpoint:001": {"through": "endpoint:002"},
                                           "endpoint:002": {"through": FW}})
        self.assertEqual(nodes["endpoint:001"]["parent_id"], "endpoint:002")
        _, nodes = graph(*two, placements={"endpoint:001": {"through": "endpoint:002"},
                                           "endpoint:002": {"through": "endpoint:001"}})
        self.assertEqual(nodes["endpoint:001"]["placement_through"]["state"], "unplaced")

    def test_the_file_beside_the_graph_is_applied_or_ignored_with_a_warning(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)

        def path(name):
            return os.path.join(tmp, name)

        def write(name, doc):
            with open(path(name), "w", encoding="utf-8") as f:
                json.dump(doc, f)

        def scan():
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(Pipeline().run([
                    "--scored", path("scored.json"), "--network", path("network.json"),
                    "--no-device-cves", "--no-cve-vectors", "--no-name-lookup",
                    "-o", path("graph.json")]), 0)
            with open(path("graph.json"), encoding="utf-8") as f:
                doc = json.load(f)
            return doc, next(n for n in doc["nodes"] if n["node_id"] == "endpoint:006")

        write("scored.json", {"endpoints": [agent()], "cves": {}})
        write("network.json", network())
        write("placements.json", {"endpoint:006": {"through": FW, "name": "fw"}})
        self.assertTrue(scan()[1]["behind_nat"]["manual"])
        write("placements.json", {"endpoint:006": FW})
        doc, laptop = scan()
        self.assertEqual(laptop["placement"], "unplaced")
        self.assertIn({"type": "placements_invalid"}, doc["metadata"]["warnings"])


    def test_kept_when_the_snmp_question_assembles_the_graph_again(self):
        from snmp_fakes import FakeSnmpClient, load_rows
        from test_cdp import L2_CID

        net = network()
        net["nodes"][0]["fdb"].append({"mac": L2_CID, "port": "Gi1/0/2", "vlan": 10})
        net["nodes"][0]["arp"][L2_CID] = "172.20.10.100"
        net["warnings"] = [{"type": "seed_no_answer", "ip": "192.0.2.1"}]
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        for name, doc in (("scored", {"endpoints": [agent()], "cves": {}}), ("network", net),
                          ("placements", {"endpoint:006": {"through": FW}})):
            with open(os.path.join(tmp, f"{name}.json"), "w", encoding="utf-8") as f:
                json.dump(doc, f)
        client = FakeSnmpClient({"172.20.10.100": load_rows("cisco_l2_switch.snmp")})
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            Pipeline(snmp_client=client).run([
                "--scored", os.path.join(tmp, "scored.json"), "--network",
                os.path.join(tmp, "network.json"), "--no-device-cves", "--no-cve-vectors",
                "--no-name-lookup", "--probe-unmanaged-snmp", "-o", os.path.join(tmp, "graph.json")])
        with open(os.path.join(tmp, "graph.json"), encoding="utf-8") as f:
            doc = json.load(f)
        nodes = {n["node_id"]: n for n in doc["nodes"]}
        self.assertIn(f"device:{L2_CID}", nodes)        # it was assembled again
        self.assertTrue(nodes["endpoint:006"]["behind_nat"]["manual"])
        self.assertIn(net["warnings"][0], doc["metadata"]["warnings"])


class TestReasons(unittest.TestCase):
    def reason(self, ip, net=None):
        return graph(agent(ip=ip, status="disconnected"), net=net)[1]["endpoint:006"]["placement_reason"]

    def test_outside_every_subnet_or_in_one(self):
        self.assertEqual(self.reason("192.168.10.10"), "outside")
        self.assertEqual(self.reason("172.20.10.77"), "not_in_switch_tables")
        self.assertEqual(self.reason("172.20.11.77"), "not_in_switch_tables")   # the /23
        self.assertEqual(self.reason(None), "not_in_switch_tables")

    def test_without_masks_a_devices_own_24_counts_and_no_crawl_says_nothing(self):
        net = network()
        del net["nodes"][0]["addresses"]
        self.assertEqual(self.reason("172.20.99.77", net), "not_in_switch_tables")
        self.assertEqual(self.reason("172.20.10.77", net), "outside")
        self.assertEqual(self.reason("192.168.10.10", {"nodes": [], "edges": []}),
                         "not_in_switch_tables")

    def test_masks_from_the_address_table(self):
        base = "1.3.6.1.2.1.4.20.1.3."
        self.assertEqual(parse_addresses([(base + "172.20.70.1", "255.255.255.252"),
                                          (base + "127.0.0.1", "255.0.0.0"),
                                          (base + "10.0.0.1", "0.0.0.0"),
                                          (base + "10.0.0.2", None)]), ["172.20.70.1/30"])


class TestRoutes(unittest.TestCase):
    NAT = {"node_id": "host:fw", "outside_ip": OUTSIDE, "manual": True}

    def nodes(self, **laptop):
        return [{**host("endpoint:lap", None, cves=[cve("L", 9.0)], agent="lap"), **laptop},
                host("host:fw", 10, unmanaged=True),
                host("endpoint:db", 10, cves=[cve("D", 9.0)], agent="db"),
                host("endpoint:far", 20, cves=[cve("F", 9.0)], agent="far"),
                dev("device:r", "router", [10, 20])]

    def crossed(self, doc, start, target):
        block = next(t for t in doc["targets"] if t["id"] == target)
        route = next(r for r in block["routes"] if r["start"] == start)
        return route, [s["through"] for s in route["steps"] if s["kind"] == "transit"]

    def test_an_entry_and_a_target_through_the_nat_node(self):
        doc = run(self.nodes(behind_nat=self.NAT),
                  {i: {"importance": "high"} for i in ("endpoint:db", "endpoint:far", "endpoint:lap")})
        route, through = self.crossed(doc, "endpoint:lap", "endpoint:db")
        self.assertEqual(through, ["host:fw"])
        self.assertFalse(route["crosses_router"])
        self.assertIn("pass the NAT at host:fw", route["narrative"])
        route, through = self.crossed(doc, "endpoint:far", "endpoint:lap")
        self.assertEqual(through, ["device:r", "host:fw"])
        self.assertTrue(route["crosses_router"])

    def test_nat_is_not_crossed_by_the_node_itself_or_a_neighbour_behind_it(self):
        nodes = self.nodes(behind_nat=self.NAT) + [
            {**host("endpoint:two", None, cves=[cve("T", 9.0)], agent="two"), "behind_nat": self.NAT}]
        doc = run(nodes, {"endpoint:lap": {"importance": "high"}})
        for start in ("host:fw", "endpoint:two"):
            self.assertEqual(self.crossed(doc, start, "endpoint:lap")[1], [])

    def test_an_adjacent_only_weakness_does_not_cross_nat(self):
        nodes = self.nodes(behind_nat=self.NAT)
        nodes[2]["top_cves"] = [cve("ADJ", 9.0, av="ADJACENT")]
        doc = run(nodes, {"endpoint:db": {"importance": "high"}})
        self.assertNotIn("endpoint:lap", [r["start"] for r in doc["targets"][0]["routes"]])

    def test_an_unplaced_host_is_in_no_route_and_listed(self):
        doc = run(self.nodes(placement="unplaced", placement_reason="outside"),
                  {i: {"importance": "high"} for i in ("endpoint:db", "endpoint:lap")})
        self.assertNotIn("endpoint:lap", [s["id"] for s in doc["starting_points"]])
        self.assertEqual(next(t for t in doc["targets"] if t["id"] == "endpoint:lap")["routes"], [])
        entry = next(n for n in doc["not_placed"] if n["id"] == "endpoint:lap")
        self.assertEqual(entry["placement"], "outside")


if __name__ == "__main__":
    unittest.main()
