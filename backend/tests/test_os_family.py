"""Each node's ``os`` field and its family: agents, network devices, and
unmanaged hosts with and without an operating-system CPE from nmap."""

import offline  # noqa: F401  (no test reaches the internet)
import unittest

import test_service_scan as scan
from vulnmapper.assemble import assemble
from vulnmapper.osfamily import agent_os, cpe_os


def cpe(text):
    return cpe_os([{"cpes": None}, {"cpes": ["cpe:/a:openbsd:openssh:8.2p1", text]}])


class TestFamily(unittest.TestCase):
    def test_agent_platforms(self):
        for platform, name, family in (
                ("windows", "Microsoft Windows 11 Pro", "windows"), ("ubuntu", "Ubuntu", "linux"),
                ("rhel", "Red Hat Enterprise Linux", "linux"), ("amzn", "Amazon Linux", "linux"),
                ("opensuse-leap", "openSUSE Leap", "linux"), ("ol", "Oracle Linux Server", "linux"),
                ("darwin", "macOS", "macos"), ("darwin", None, "macos"),
                ("freebsd", "BSD", "other"), ("sunos", "Solaris", "other"),
                (None, None, "unknown"), ("", "", "unknown")):
            with self.subTest(platform=platform):
                self.assertEqual(agent_os(platform, name, "1")["family"], family)
        self.assertEqual(agent_os("ubuntu", "Ubuntu", "22.04"),
                         {"name": "Ubuntu", "version": "22.04", "platform": "ubuntu", "family": "linux"})

    def test_nmap_os_cpes(self):
        for text, family in (("cpe:/o:microsoft:windows", "windows"),
                             ("cpe:/o:microsoft:windows_server_2019", "windows"),
                             ("cpe:/o:linux:linux_kernel", "linux"),
                             ("cpe:/o:canonical:ubuntu_linux", "linux"),
                             ("cpe:/o:apple:mac_os_x:10.15", "macos"),
                             ("cpe:/o:cisco:ios", "network"), ("cpe:/o:mikrotik:routeros", "network"),
                             ("cpe:/o:freebsd:freebsd", "other")):
            with self.subTest(cpe=text):
                self.assertEqual(cpe(text)["family"], family)
        self.assertEqual(cpe("cpe:/o:apple:mac_os_x:10.15")["version"], "10.15")
        self.assertIsNone(cpe("cpe:/h:axis:p3225"))      # an application or hardware CPE is no OS


class TestOnNodes(unittest.TestCase):
    def test_assembled_nodes(self):
        network = {"nodes": [{"chassis_id": "sw", "ip": "10.0.0.1", "pollable": True, "status": "online",
                              "vendor": "Cisco", "firmware": "12.2", "software_family": "cisco_ios",
                              "fdb": [{"mac": "28:f1:0e:31:3f:0c", "port": "Fa0/1", "vlan": 20}]}],
                   "edges": []}
        agent = {"agent_id": "001", "status": "active", "vendor": "windows",
                 "model": "Windows 11", "firmware": "10.0"}
        nodes = {n["node_id"]: n["os"] for n in assemble([agent], network)["nodes"]}
        self.assertEqual(nodes, {
            "device:sw": {"name": "Cisco", "version": "12.2", "platform": "cisco_ios", "family": "network"},
            "endpoint:001": {"name": "Windows 11", "version": "10.0", "platform": "windows",
                             "family": "windows"},
            "host:28:f1:0e:31:3f:0c": {"name": None, "version": None, "platform": None,
                                       "family": "unknown"}})

    def test_service_scan_sets_an_unmanaged_host(self):
        service = ('<port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds">'
                   "<cpe>cpe:/o:microsoft:windows</cpe></service></port>")
        unknown = {"name": None, "version": None, "platform": None, "family": "unknown"}
        found = scan.endpoint("ep:a", ip="10.0.0.5", os=dict(unknown))
        silent = scan.endpoint("ep:b", ip="10.0.0.6", os=dict(unknown))
        stage = scan.TestStage()
        stage.setUp()
        stage.run_it(scan.graph(found, silent), scan.FakeRunner(scan.nmaprun(
            scan.host_xml("10.0.0.5", service), scan.host_xml("10.0.0.6", scan.SSH_SERVICE_PORT))))
        self.assertEqual(found["os"]["family"], "windows")
        self.assertEqual(silent["os"], unknown)


if __name__ == "__main__":
    unittest.main()
