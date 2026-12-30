# Wazuh Network Topology Mapper and Attack Path Analysis Plugin

A plugin for the Wazuh dashboard that maps a network and shows where its
vulnerabilities sit. Network devices come from an SNMP crawl that follows LLDP
and CDP. Endpoints and their CVEs come from Wazuh. A Python scanner joins the
two into one graph, and the plugin draws it inside the Wazuh dashboard.

## Features

**Discovery**
- SNMP crawl (v2c or v3) that starts from the server's default gateway and LLDP neighbours, or from configured seed addresses.
- Follows LLDP and CDP neighbour tables from device to device.
- Places each host on the switch port it sits on: an LLDP announcement first, then the switches' forwarding (FDB) tables, then its subnet. ARP tables link IP and MAC addresses.
- Access points are detected from the Cisco wireless MIB or their CDP platform. Their Wi-Fi clients are placed under them with SSID and radio.
- Hosts without a Wazuh agent are found in the same tables and marked unmanaged. Each gets its MAC type, the IEEE vendor and a reverse DNS name.
- Optional: ask unmanaged hosts for their identity over SNMP, or service-scan them with nmap.

**Liveness** (on after an install, off by default otherwise)
- Every 60 seconds, checks whether the nodes on the map still answer: Wazuh agent check-in, SNMP, ping, an access point's client list, or a switch's forwarding table.
- Nodes that stop answering are greyed out on the map and are not used as attack path starts.
- Optional, off by default: start a full scan when something new appears.

**Vulnerabilities**
- Endpoint CVEs from the Wazuh indexer. If Wazuh indexed nothing for the Wazuh server itself, its packages are matched with OSV.dev.
- Device CVEs from NVD, looked up by vendor, software family and version (CPE first, then keyword).
- Configuration checks on each device from SNMP data the crawl already reads, such as telnet or HTTP management, SNMP without authentication, default communities, spare ports in used VLANs, access ports in the default VLAN, BPDU guard and port security. Each check cites a DISA STIG or SRG rule (Cisco IOS Switch STIGs, Network Device Management and Layer 2 Switch SRGs), or NVD CVE-1999-0517 for default communities, and uses that source's severity. A check no source rates is shown as Advisory.
- OVSS score for every finding and node. It uses the CVSS base score (from the CVE record's CNA, then an ADP, then the scanner), the asset's exposure (egress router, routed or isolated VLAN), its dependants and the criticality the owner gave it, and threat data from CISA KEV and FIRST EPSS. Each finding gets a P0 to P3 tier.

**Attack paths** (NIST IR 7788)
- Starting points are managed hosts with at least one CVE, unmanaged hosts, and groups of spare switch ports in a VLAN in use.
- Targets are the critical assets: those the owner gave a criticality (high, moderate or low, as in FIPS 199).
- Assets in one VLAN reach each other directly. Different VLANs connect only through a router or layer 3 switch with an up interface in both.
- Each step has a value: 1 to cross a router, and 0.9, 0.6 or 0.2 for a CVE step (by attack complexity) or a misconfiguration step. A route's likelihood is the product of its steps. The best route per start and target is kept, with up to ten routes per target.
- Firewall rules and attacks that need an account or a user action are not modelled.

**Vulnerability report**
- Lists assets ranked by OVSS, or shows one asset, with filters for severity, confidence and attack paths.
- Exports to PDF through the browser's print dialog.

**Recommendations**
- One action plan for the whole network, built from the report's findings and grouped across assets.
- Each item's status (open, in progress, done or accepted risk) is saved on the server.

**Scheduled scans and history**
- Scans can run every 1, 3, 6 or 12 hours, or daily at a set hour. Scheduled scans run with every active check off.
- The last 10 successful scans are kept, each with what changed since the previous one.

## Requirements

- Wazuh 4.14.8, whose dashboard is OpenSearch Dashboards 2.19.6. That is the only version tested and the only one with a release zip.
- Python 3.10 or later on the Wazuh server, with `python3-venv` (the installer adds it).
- Network access from the Wazuh server:
  - SNMP (UDP 161) to the network devices.
  - The Wazuh Manager API (default port 55000) and the Wazuh indexer (default port 9200).
  - HTTPS to NVD (`services.nvd.nist.gov`), cve.org (`cveawg.mitre.org`), CISA (KEV), `epss.empiricalsecurity.com` (EPSS) and `api.osv.dev`.
  - GitHub, for the online install.
- Without internet, scans still run. Device CVE lookups use the NVD cache, and devices with no cached answer are marked unavailable. The KEV and EPSS feeds use the last downloaded copy. With no copy, every CVE scores as not in KEV with EPSS 0, and the Overview warns that scores may be understated. A slow or missing cve.org never fails a scan.

## Install

On the Wazuh server:

```
curl -sO https://raw.githubusercontent.com/ansari-mannan/Wazuh-Network-Mapper/main/scripts/ntm-install.sh
sudo bash ntm-install.sh -i
```

The script finds the latest release and the plugin zip for this dashboard's
version, and checks both against `SHA256SUMS`. Then it sets up the credentials:

- It reads the Wazuh API and indexer passwords from `wazuh-install-files.tar`, which Wazuh's assisted installer leaves behind. It looks in your home folder, `/root` and the current folder, and asks for the file's path if it finds none. Press Enter at any question to type the passwords instead.
- It asks for an SNMP community (optional).
- It tests both logins before installing anything.

The install writes its progress to `/var/log/ntm-install.log`. It needs a
terminal for the questions, so `curl ... | bash` stops at once.

For an unattended install, pass `-y`. Under `-y` it uses the passwords from
`wazuh-install-files.tar` when it finds the file, and otherwise needs them as flags:

```
sudo bash ntm-install.sh -i -y --wazuh-pass W --indexer-pass I --snmp-community C
```

Passwords given as flags show up in the process list. `-h` lists every option.

Without internet, copy the release's `ntm-<tag>.tar.gz`, `vulnmapper-<version>.zip`
and `SHA256SUMS` into a folder on the server and run
`sudo bash ntm-install.sh -i --offline /path/to/folder`. The bundle carries the
scanner's Python packages, but `python3-venv` must already be installed.

**Upgrade.** `sudo bash ntm-install.sh --upgrade` installs the latest release
over an existing install. It keeps the env file and the data, and asks for
credentials only if the env file's `WAZUH_PASS` or `INDEXER_PASS` is empty.
`-i` refuses on a server that already has the plugin, and `--upgrade` refuses on
one that does not.

**Uninstall.** `sudo bash ntm-install.sh -u` removes the plugin, its
configuration block, its systemd drop-in and `/opt/vulnmapper`, then restarts
the dashboard. It keeps the scan data in `/var/lib/vulnmapper` and the
credentials in `/etc/vulnmapper`, unless `--purge` is given. It shows what it
will remove and asks first (`-y` skips the question). The standalone uninstaller
does the same without a release or network:

```
curl -sO https://raw.githubusercontent.com/ansari-mannan/Wazuh-Network-Mapper/main/scripts/plugin-uninstall.sh
sudo bash plugin-uninstall.sh            # add --purge to delete data and credentials
```

## First run

1. Open the "Network Topology Mapper" card in the THREAT INTELLIGENCE section of
   Wazuh's Overview page. The plugin is also in the menu under Security, and at
   `https://<server>/app/vulnmapper`.
2. Set an SNMP community. Scheduled scans and the liveness check use the one in
   the env file (`VULNMAPPER_SNMP_COMMUNITY`). A community typed on Scan settings
   is used for that one scan.
3. On Scan settings, select Run scan. The first scan can take a few minutes. It
   fetches the threat feeds and looks up device CVEs in NVD.
4. To use the service scan of unmanaged hosts, install nmap on the Wazuh server
   (`sudo apt install nmap` or `sudo dnf install nmap`). Then select Check again
   on Scan settings and turn the switch on. Until nmap is installed, the switch
   is disabled.

## Configuration

Credentials live in `/etc/vulnmapper/vulnmapper.env` (root:wazuh-dashboard,
mode 640). After editing it, restart the dashboard with
`sudo systemctl restart wazuh-dashboard`.

| Variable | Use |
| --- | --- |
| `WAZUH_HOST`, `WAZUH_PORT`, `WAZUH_USER`, `WAZUH_PASS` | Wazuh Manager API (agents, inventory, liveness check-ins) |
| `INDEXER_HOST`, `INDEXER_PORT`, `INDEXER_USER`, `INDEXER_PASS` | Wazuh indexer (endpoint CVEs) |
| `WAZUH_CA_BUNDLE`, `INDEXER_CA_BUNDLE`, `VULNMAPPER_VERIFY_TLS` | TLS verification, off by default. A scan without it says so on the Overview |
| `VULNMAPPER_SNMP_COMMUNITY` | SNMP v2c community used as written, tried first |
| `SNMP_COMMUNITIES`, `SNMP_COMMUNITY` | more v2c communities |
| `SNMP_V3_USER`, `SNMP_V3_AUTH_PROTO`, `SNMP_V3_AUTH_KEY`, `SNMP_V3_PRIV_PROTO`, `SNMP_V3_PRIV_KEY` | an SNMP v3 credential |
| `NVD_API_KEY` | optional. NVD allows a request every 0.8 s with a key instead of every 6 s. It can also be saved on Scan settings |

Plugin settings live in the `# BEGIN vulnmapper` block of
`/etc/wazuh-dashboard/opensearch_dashboards.yml`. The installer writes
`backendDir`, `pythonBin`, `graphPath`, `liveness.enabled: true`,
`liveness.autoRescan: false` and `wazuhCard.section`. Other `vulnmapper.*`
settings that can be added there:

| Setting | Default | Use |
| --- | --- | --- |
| `seeds` | none | IP addresses the crawl starts from; with none, the server's gateways that answer SNMP |
| `deviceCves` | true | look up device CVEs in NVD |
| `checkDefaultCommunities`, `checkManagementPorts`, `probeUnmanagedSnmp`, `nmapUnmanaged` | false | starting position of the active-check switches on Scan settings |
| `scanTimeoutSeconds` | 1800 | stop a scan after this long |
| `reportOrg` | Network Vulnerability Assessment | the name on the report cover |
| `liveness.intervalSeconds`, `liveness.missThreshold`, `liveness.agentMaxAgeSeconds` | 60, 2, 30 | liveness timing |
| `liveness.autoRescan`, `liveness.minRescanIntervalSeconds` | false, 120 | start a scan when something new appears |
| `wazuhCard.enabled`, `wazuhCard.section` | true, THREAT INTELLIGENCE | the card on Wazuh's Overview page |

Restart the dashboard after changing the block. `sudo bash ntm-install.sh
--upgrade --section "ENDPOINT SECURITY"` moves the card.

## Development

```
backend/   the Python scanner (vulnmapper) and its tests
plugin/    the OpenSearch Dashboards plugin
scripts/   install, uninstall, release and development scripts
data/      a synthetic sample scan
docs/      code tour, design decisions, operations and releasing
```

`scripts/run.sh` starts OpenSearch Dashboards with the plugin, from a source
checkout next to this repository (2.19.3 by default, Node.js 18.19.0). It loads
credentials from `~/.vulnmapper.env`, a copy of `backend/.env.example`. The
plugin is then at http://localhost:5601/app/vulnmapper. `plugin/README.md`
covers the plugin setup and `backend/README.md` covers each scanner stage.

Tests:

```
cd backend && python -m pytest -q && python -m unittest discover -s tests
# from the OpenSearch-Dashboards checkout:
node_modules/.bin/jest --config plugins/vulnmapper/test/jest.config.js
node_modules/.bin/tsc -p plugins/vulnmapper/tsconfig.json --noEmit
scripts/test-ntm-install.sh
scripts/test-plugin-uninstall.sh
scripts/test-wazuh-install.sh
```

The backend tests and the plugin's jest tests also run in GitHub Actions. To
build a release, see [docs/RELEASING.md](docs/RELEASING.md). To install a zip
you built yourself, see [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Security notes

- Credentials are read only from the env file and the process environment.
  The plugin passes them to the scanner in its environment, never as arguments.
  A community typed on Scan settings goes the same way and is never stored.
- The installer sends the login test passwords to curl on stdin. It reads
  `wazuh-install-files.tar` into memory and never extracts it, and its log names
  only where a password came from.
- `opensearch_dashboards.yml` holds no secrets.
- TLS certificates of the Wazuh API and indexer are not verified by default,
  because Wazuh's own certificates are self-signed. Set `VULNMAPPER_VERIFY_TLS`
  or a CA bundle to verify them.
- A normal scan sends SNMP read requests to devices and reverse DNS queries to
  the site's DNS server. Liveness sends pings and SNMP reads. The active checks
  on Scan settings are off by default and each sends more:
  - default communities: two read-only SNMP requests per device with `public` and `private`;
  - management ports: one TCP connection to ports 23 and 80 on devices that do not report them;
  - SNMP question: the scan's SNMP credential goes to every unmanaged host (at most 256), and those hosts are not verified;
  - nmap: `nmap -sV` against unmanaged hosts only.
- The plugin never installs packages. It runs as the `wazuh-dashboard` user.

## Authors

- Ahmad Naaem Saad ([github.com/AhmadNaaem](https://github.com/AhmadNaaem))
- Abdul Mannan Ansari ([github.com/ansari-mannan](https://github.com/ansari-mannan))
- Muhammad Hasan ([github.com/hasan8733](https://github.com/hasan8733))

Developed at the CYFOR Cybersecurity and Networking Research Lab.

## License

MIT, copyright CYFOR Cybersecurity and Networking Research Lab. See [LICENSE](LICENSE).
