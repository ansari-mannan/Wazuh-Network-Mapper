# vulnmapper: Network Topology Mapper plugin

An OpenSearch Dashboards plugin that shows the network topology graph produced
by the Python scanner in `../backend`. It appears in the dashboard's left menu
as **Network Topology Mapper** and has:

- **Overview** (each count opens the map on what it counts): network devices by type, endpoints by status, endpoints and
  devices by OVSS tier, failed device configuration checks by severity, how
  many hosts have a Wazuh agent, and cards for every page.
- **Topology map**: the graph as a tree or by VLAN, with search, filters,
  colour modes, a minimap and image export (see "The map"), and a
  drawer for each device or endpoint (see "The device drawer"). A link between two devices shows
  each device's port next to that device; a host link shows the switch port.
- **Scan settings**, in tabs (`/scan?tab=run`, `schedule`, `credentials`
  or `history`): run a scan, with its options in three cards, the button and
  status in a bar that stays in view, and Reset scan data folded away at the
  bottom; schedule scans; the NVD API key and what the last scan connected
  with; the scan history and the last scan stage by stage.
- **Vulnerability report**: a ranked, exportable report of the CVEs and
  configuration findings per asset (see below).
- **Recommendations**: a network-wide, prioritised and trackable action plan
  (see below).
- **Attack paths**: the likely routes to your critical assets (see below).

The server side reads the graph file and runs the scanner; the scanner itself
is unchanged.

## Compatibility

| Component | Version |
|---|---|
| OpenSearch Dashboards | 2.19.3 |
| Wazuh dashboard | 4.14.0 / 4.14.1 (based on OpenSearch Dashboards 2.19.3) |
| React / React DOM | 16.14 (from the dashboard) |
| react-router-dom | 5.3 (from the dashboard) |
| OUI (`@elastic/eui`) | 1.19.0 (from the dashboard) |
| TypeScript | 4.0 (from the dashboard) |
| Node.js | 18.19.0 |

Packages added by the plugin, pinned in `package.json`:

| Package | Version | Note |
|---|---|---|
| react-flow-renderer | 10.3.17 | React 16 release of React Flow |
| @dagrejs/dagre | 2.0.4 | layout of the tree |
| elkjs | 0.9.3 | layout of the VLAN view, in a web worker loaded on first use |
| html-to-image | 1.11.11 | the map as PNG or SVG; the version React Flow's docs pin |
| lucide-react | 0.303.0 | newest release whose typings parse under TypeScript 4.0 |
| @types/d3-dispatch | 3.0.1 | resolution: typings for TypeScript 4.0 |
| @types/d3-selection | 3.0.3 | resolution: typings for TypeScript 4.0 |

## Configuration

Set these in `opensearch_dashboards.yml` (or the dev config below):

| Key | Meaning |
|---|---|
| `vulnmapper.backendDir` | folder containing the scanner (`python -m vulnmapper` runs there) |
| `vulnmapper.graphPath` | graph JSON the scanner output is written to and the UI reads |
| `vulnmapper.pythonBin` | Python interpreter for the scanner (default `python3`) |
| `vulnmapper.deviceCves` | look network devices' software up in NVD during a scan (default `true`; `false` starts scans with `--no-device-cves`) |
| `vulnmapper.checkDefaultCommunities` | where the Scan settings switch "Try default SNMP names" starts (default `false`); the switch's position is what a scan uses |
| `vulnmapper.checkManagementPorts` | where the switch "Check telnet and web admin" starts (default `false`); on, the scan runs with `--check-management-ports` |
| `vulnmapper.probeUnmanagedSnmp` | where the switch "Ask unmanaged hosts by SNMP" starts (default `false`); on, the scan runs with `--probe-unmanaged-snmp` |
| `vulnmapper.nmapUnmanaged` | where the switch "Scan unmanaged hosts" starts (default `false`); on, the scan runs with `--nmap-unmanaged`, which actively probes the discovered unmanaged hosts (nmap must be installed) |
| `vulnmapper.scanTimeoutSeconds` | a scan still running after this many seconds is stopped (SIGTERM, then SIGKILL 10 s later) and fails with "scan timed out", keeping the previous files (default `1800`, at least `60`) |
| `vulnmapper.seeds` | IP addresses the network crawl starts from, each passed as `--seed` (default none: the dashboard server's gateways, those of its default routes and of its routes to private ranges, and its LLDP neighbours; the crawl starts from every one that answers SNMP, often wrong in a container). With seeds set, the default gateways and LLDP neighbours that answer are crawled too. `metadata.seeds` lists the gateways and neighbours tried, as `{ip, answered}`, never the seeds set here; shown on the Scan settings page |
| `vulnmapper.wazuhCard.enabled` | add a card for this plugin to the Wazuh Overview page (default `true`) |
| `vulnmapper.wazuhCard.section` | the Overview section the card goes in, by its header (default `THREAT INTELLIGENCE`; also e.g. `ENDPOINT SECURITY`, `SECURITY OPERATIONS`, `CLOUD SECURITY`) |
| `vulnmapper.reportOrg` | the organisation/owner name shown on the vulnerability report's cover (default `Network Vulnerability Assessment`) |

`backendDir` and `graphPath` have no default; until they are set, the API
returns an error saying which key is missing.

An NVD API key is optional. Save one in the "NVD API key" box on Scan settings, Credentials
(stored in `nvd-key` beside the graph, mode 600; the browser only ever sees
"Key saved here on <date>", "Key from the server's environment" or "No
key, so lookups are slower"), or set `NVD_API_KEY` in the dashboard server's
environment (like `WAZUH_PASS`). A saved key beats the environment's. Either
reaches the scanner and the rescore as `NVD_API_KEY` in the child's
environment, never on the command line.

## SNMP credentials

A community typed in the scan form is tried first on each device; a device
that does not answer it is tried with the server's SNMP settings
(`SNMP_COMMUNITIES`, `SNMP_COMMUNITY`, `SNMP_V3_*`). The liveness passes reuse
the last typed community the same way; automatic and scheduled scans use the
server's settings only. The graph's `metadata.snmp` lists the device node ids
under `entered` and `server` (never a community). When a typed community fell
back on any device, the graph carries `{"type": "snmp_fallback", "devices":
[names]}`, shown in the scan-complete toast and the result box under Run
scan (both "Scan completed with a warning", as for an empty crawl, a failed
stage or invalid targets), on the Overview and on Scan settings (under Credentials, "The
community you typed, on 3 of 5 devices. The scan fell back to the server's on
2."; "The server's community, on 5 devices" when none was typed). When
no device answers either, the previous map is kept with "No device answered
the community you entered or the server's SNMP settings".

## Device CVEs

Switches, firewalls and access points get their CVEs from NVD by software
version (see "Device CVEs" in `../backend/README.md`). In the drawer a
device shows, like a host, its risk summary and its Vulnerabilities, plus a
Software row with the product it was matched as and one line saying what the
findings rest on, e.g. "Potential: matched by software version (Cisco IOS
12.2(55)SE12) against NVD on 9 Oct 2026. A version match does not confirm the
affected feature is in use." A device that is Unscored says why in one
sentence: its software could not be identified, it was never polled, NVD
could not be reached, NVD does not list its version, or (for a product with no
exact identifier) no NVD entry names it. A result served from an old cached
answer because NVD could not be reached is marked stale.

## The map

Nothing here changes the scan's files, the scores, the attack paths or the
report: it only changes what the map shows.

- **VLAN view**: network devices in a Core box on top, every host in the box of
  its VLAN; without one, its SSID's (Wi-Fi), its /24's or "Unknown VLAN".
- **Filters** (left panel): VLAN, device, connection, role, OS family and
  status; the Overview's links add risk tier, Wazuh agent, endpoint status and
  configuration finding. They are kept in the URL
  (`/topology?vlan=20,30&os=windows&status=up`; values the graph does not have
  are ignored). They choose hosts: the network
  devices stay as the map's skeleton. Exceptions: the Role filter, "Network
  devices" chosen alone (it hides the hosts), the Overview's configuration
  findings, and the risk tier, which covers hosts and devices and keeps the
  devices linking them to the rest, faded. With a VLAN chosen, the devices
  none of its hosts is behind fade. Offline hosts are left out by the chip
  "Status: Up, Discovered"; its ✕ brings them back. "PCs (9, 4 shown)" means
  other filters hide five. An attack route always shows in full,
  its filtered-out nodes marked "hidden by filter".
- **Behind NAT**: a host behind another node's address hangs off that node by a
  dashed "NAT" link and has a "Behind NAT" tag. Hosts the scan could not place
  are left out, and the "Showing" line counts them ("1 not placed"). The Placement
  filter's "Not placed" draws them in a row under the map; their drawer says why. When nothing could be
  placed (no network device answered), it starts ticked and a note says so.
- **Search** ("/"): name, IP, MAC in any notation, or node id. It also finds
  hosts a filter or a bubble hides, and brings the chosen one back until the
  filters change.
- **Colour by** risk, status, OS family or VLAN. There are ten VLAN colours, so
  two VLANs of a large network can share one.
- A switch or access point with more than 12 hosts shows them as one
  "+N hosts" bubble (in the VLAN view, one per box). A click opens it, "−" on
  the switch folds it; a route, a filter or a search opens it by itself.
- **Re-arrange** forgets the dragged positions of the view shown. Each view
  keeps its own, in this browser, for the current scan.
- **Clear view** empties the canvas until Reload or a new scan.
- **Export** saves everything the map shows, with the legend, scan time and
  filters, as `ntm-map-<scan date>.png` or `.svg`. A very large map is scaled
  down to 8000 px in a PNG; the SVG is not. **JSON** saves the visible nodes
  (with their `position` in the current view) and links, the `filters`,
  `colour_by`, `view` and `scan_time`; a bubble lists its visible `hosts`.

## The device drawer

A click on a node opens its drawer. The header names the device, its tier and
why ("Driven by CVE-…"), how it was found, and has the **Criticality** menu: High, Moderate or
Low, which raises the asset's OVSS and makes it a target on Attack paths. The button
shows the level once one is set, and the menu then also has Unmark. A host with no place on the map also has **Connected through**: choose the device or host it sits
behind (a NAT firewall, say), or Clear. It is saved in `placements.json` at once and the next scan
draws it; if the node is gone by then the drawer says so. The rest is in four tabs, and the open one stays from one device to the
next:

- **Overview**: a device's front panel (Ports), then Device info: status (with liveness on: the state and when it was last seen), role, addresses,
  vendor (a host's from its MAC) and model (not for a Wazuh host), a network device's
  firmware or a host's OS and VLAN, how many CVEs, configuration findings and open
  ports there are (each a link to its tab).
- **Vulnerabilities**: the risk figures and the CVE list.
- **Configuration**: a network device's configuration checks.
- **Details**: every other fact: the full identity, a host's open ports, and
  the ports the topology uses.

`/topology?node=<node id>` opens the map zoomed to a device with its drawer, and
`&tab=overview`, `vulnerabilities`, `configuration` or `details` picks the tab.

## Attack paths

Set the critical assets at the top of the page, or with Criticality in a device's
drawer. The
routes to them are grouped by what the attacker starts from: "From infected
PCs" (hosts with a Wazuh agent, assumed taken over), "From unmanaged hosts" and
"From spare switch ports". A group without routes is not shown; the collapsed ones
are kept in the URL (`?closed=managed_host`). In a group the routes to the most
critical asset come first, then the most likely.

A card shows its route as a chain, for example "Spare port Gi1/0/12 on HP-Switch
→ L3-Switch → db-01", with every switch and router the traffic crosses. A hop
opens that device's drawer. A route of more than 6 hops shows the first two and
the last two, and all of them in a tooltip. "Show on map" draws the route on the
topology map. The panel on the right explains the selected route step by step.

A host behind NAT is an entry and a hop like any other, through its NAT node. A
host with no place on the map is in no route, and is listed under "Not placed on the map".

## OVSS on the pages

Every node carries its OVSS (`risk_score`) and tier (`node_tier`, P0 to P3; see
"OVSS" in `../backend/README.md`). One rule (`public/lib/riskRule.ts`) drives
the map, the flyout, the overview and the scan history: a node is coloured and
badged by its tier (P0 red, P1 orange, P2 yellow, P3 blue), or by its worst
configuration finding when that is more severe (a high finding in the P1
colour, medium in P2's), so a calm tier never hides a high finding. A node
with no tier but with configuration findings takes the colour of its worst
finding, so it never falls back to grey; anything else is grey. The flyout's Risk
panel, on the Vulnerabilities tab, shows the OVSS line ("P1, OVSS 6.125", or "No CVE data", with
the reason in its tooltip — which is not clean), the tier histogram, exposure,
dependency, criticality and KEV count. Each CVE keeps its CVSS severity and
adds its tier and score, a KEV badge, EPSS, where its CVSS score came from
(CNA, ADP or the scanner, with the version) and a ≠ mark when the CNA/ADP
and scanner scores disagree. The overview's risk panel counts assets by
tier. When the scan could not get the KEV or EPSS feed, the overview and the
report warn that scores may be understated. A graph written before OVSS has
no tiers; its nodes show as not scored.

## Configuration checks

Each polled device is checked against a short list of configuration rules
over SNMP (see "Configuration checks" in `../backend/README.md`). The detail
drawer shows them on its **Configuration** tab:

- a summary line, e.g. "5 of 8 checks failed (3 medium, 2 advisory); 2
  unknown, 1 not checked.";
- each failed check: its title, a severity badge (the severity the publishing
  body gave, or "Advisory" when none did), why it matters, the evidence
  ("22 ports: Fa1/0/3, Fa1/0/4, Fa1/0/5 and 19 more."), the fix, and its
  references as links ("DISA STIG V-220630, CAT II", "Related: ..." when the
  rule is related rather than exact);
- the checks that could not be decided (unknown, not checked), one quiet line
  each with the reason.

A device without checks says why: it was never polled, the graph predates the
checks, or the graph's checks came from captures that did not include it.
Configuration findings do not change a node's OVSS; they colour it when they
are more severe than its tier, or when it has none. The overview's
"Device configuration" panel counts the failed checks of every checked device
by severity.

A telnet or HTTP finding from the connection test says "TCP port 23 accepted
a connection from the scanner." A spare-port finding names each port with its
VLAN ("Fa1/0/5 (VLAN 40)") and says how many of them are enabled and how many
shut down, and how many ports lost their link after boot and are not counted.

## Unmanaged hosts

A host without a Wazuh agent (see "Unmanaged hosts" in
`../backend/README.md`) carries an **Unmanaged** label in the top left corner
of its node on the map. The label does not change the risk border. Its detail
flyout shows an "Unmanaged" badge and one sentence: "No Wazuh agent reports
from this machine, so its software and vulnerabilities are not known." The
Identity section adds:

- **Manufacturer**: the maker from the MAC address, "Randomised or virtual
  address (names no manufacturer)" for a locally administered one, or "Not in
  the IEEE registry". Managed hosts show this line too.
- **Name from**: "Reverse DNS" or "Its own SNMP system name", when the name
  did not come from Wazuh.
- **SNMP reports**: the system description, when the host answered the SNMP
  question. Such a host's software is then looked up like a device's, and its
  Vulnerabilities section reads like a device's ("Potential: matched by
  software version ...").

The overview's **Agent coverage** panel says, for example, "7 of 10 hosts
have a Wazuh agent", how many are unmanaged, and why it matters (CIS Controls
v8.1 Control 1 and NIST SP 800-53 CM-8 ask for an inventory of every asset).
It is information, not a finding: the other totals do not change.

## Active checks

Scan settings groups three switches under "Active checks: optional, off by
default". Each sends something the scan otherwise would not, and each says
what in one sentence:

- "Try default SNMP names": each device gets
  two extra read-only SNMP requests with those names, which the network may
  log as failed logins (`--check-default-communities`).
- "Check telnet and web admin": one TCP connection to port 23 and one to port 80 of each such
  device, closed at once; nothing is sent and no login is tried
  (`--check-management-ports`).
- "Ask unmanaged hosts by SNMP": the scan's SNMP
  credential goes to every host without an agent (at most 256), and those
  machines are not verified; a hostile one receives the credential
  (`--probe-unmanaged-snmp`).
- "Scan unmanaged hosts": `nmap -sV` actively connects to
  and probes the discovered unmanaged hosts for open ports and service
  versions, then looks those up in NVD for potential CVEs; never managed hosts
  or network devices, and nmap must be installed on the dashboard server
  (`--nmap-unmanaged`).

The config keys above set where each switch starts. The scan request carries
the switches' positions; an automatic rescan keeps the choices of the last
scan.

## Skip Wi-Fi clients

Off by default. On, the scan runs with `--skip-wifi-clients`: access points are
still polled and drawn, but no Wi-Fi client is in the graph, so neither are the
attack paths that start from one. The graph says so (`metadata.scope`
`{"wifi_clients": false}` and a `wifi_skipped` warning naming the access
points), and a note appears on the scan result, the Overview, the Attack paths
page and the map's Connection filter. The first such scan lists the missing
clients under "what changed" as "Skipped (Wi-Fi clients off)", not as removed. A Wi-Fi client with a Wazuh agent stays, since
Wazuh reports it; it then hangs off the switch port of its access point.

The scan form and the schedule each have their own switch (the schedule's is
saved in `schedule.json`). An automatic rescan does as the scan of the current
graph did, and the liveness check does not read client lists for such a graph.

## Reset scan data

Scan settings, Run a scan, in the collapsed section at the bottom. The button opens a dialog that lists what goes and
what stays, and works once RESET is typed.

| Deleted | Kept |
|---|---|
| `graph.json`, `vulnerabilities.json`, `attack_paths.json`, `liveness.json`, `recommendations.json` | `targets.json` (critical assets), `placements.json` (hosts placed by hand), `schedule.json`, `nvd-key` |
| `history/`, only with "Also delete scan history" | `history/` otherwise; every cache; the server's settings and credentials |

"Keep a backup copy" (on by default) moves the files to
`backups/reset-<UTC time>/` beside the graph; the 3 newest are kept. The reset
is refused while a scan, a recompute or a rescore runs, and while a finished
scan's CVE records are still arriving. Afterwards every page shows its empty
state, liveness pauses until a scan writes a graph, and the schedule goes on.

## Vulnerability report

The **Vulnerability report** page turns the three files a scan produces
(`graph.json`, `vulnerabilities.json`, `attack_paths.json`) into one report —
on screen and as an A4 PDF. It only displays data the scan produced; it changes
no scanner or engine.

The report ranks the assets worst first (by node OVSS, then how many P0, P1, P2
and P3 findings, then total CVEs). Each has its OVSS line, its counts by severity
split into confirmed and potential, its CVEs in OVSS order (tier, KEV/EPSS and
CVSS source on each) and its configuration findings. Choosing a device in the
filter bar shows that one alone in full: identity, open ports and detected
services, every CVE and every configuration finding.

A finding is **confirmed** when a Wazuh agent reports it from the host, and
**potential** when it is only matched by version.

The filter bar, applied with Apply or Enter:

- **Search**: an asset by name or IP, or a CVE, package or configuration finding.
- **Severity**: critical, high, medium, low, unknown.
- **Source**: Wazuh agent (the confirmed findings), NVD version match, nmap
  service scan, OSV package match.
- **Device**: one asset.
- **More**: only assets on an attack path, how many assets to list (Top N,
  default 10) and how many CVEs per asset to print (default 200).

The contents under it link to each section with its count, and stay in view on a
wide screen. **Changes since the last scan** compares the two newest scans of the
history: new and fixed CVEs, changed risk tiers, new and removed devices, and Wi-Fi
clients left out on purpose as "Skipped (Wi-Fi clients off)". Without an earlier
scan it says "No earlier scan to compare with."

**Export** writes what the filters show, changes included:

- **CSV**: one row per CVE, configuration finding and change; the `record`
  column says which. It holds every matching asset and CVE, not only those listed.
  A cell a spreadsheet would run as a formula starts with an apostrophe.
- **JSON**: the same as one document, with the filters used.
- **Print/PDF**: the browser's print; its "Save as PDF" writes an A4 file with a
  cover, executive summary, changes, methodology and sources (including how OVSS
  is computed), findings and remediation. A print stylesheet hides the dashboard
  and plugin chrome, forces a light document and starts each section on its own
  page. Keep the print dialog's "Headers and footers" on for page numbers.

The organisation name on the cover comes from `vulnmapper.reportOrg`.

## Recommendations

The **Recommendations** page aggregates every asset's honest recommended action
(the same logic as the vulnerability report's remediation) into one
network-wide, prioritised plan. Instead of reading fixes asset by asset, each
distinct action appears once, listing the assets it affects, ranked most urgent
first: by OVSS tier, then OVSS (CVE items carry the worst of their assets'),
then for the items with no tier (configuration and coverage) by severity, then
how many assets, then how many lie on an attack path. It
invents nothing: configuration fixes use the checklist's stored remediation text
verbatim, and CVE guidance stays generic and never names an invented fixed
version. There is no PDF export; it is on screen only.

A header shows progress ("5 of 14 addressed") and filters by status,
severity and asset. The asset filter takes several, says how many items each has,
and is kept in the URL (`/recommendations?asset=<node id>`). An asset's badge opens
the map on that device, with its drawer. Each item carries a status — Open, In progress, Done or Accepted risk
— set from the page. Statuses are a **shared tracker** kept in
`recommendations.json` beside the graph (the same place as `targets.json`),
written through a server route, so every viewer sees the same statuses and they
survive rescans. `open` is the default and is not stored, so the file holds only
items moved off Open; a finding that a rescan clears silently drops off the plan.

## Development setup

1. Check out OpenSearch Dashboards 2.19.3 and use Node 18.19.0 (`nvm use 18.19.0`).
2. Make this folder appear as `plugins/vulnmapper` inside the dashboard
   checkout, for example with a bind mount:

   ```
   sudo mount --bind ~/dev/Wazuh-Network-Mapper/plugin ~/dev/OpenSearch-Dashboards/plugins/vulnmapper
   mountpoint ~/dev/OpenSearch-Dashboards/plugins/vulnmapper
   ```

3. From the dashboard folder run `yarn osd bootstrap`, then
   `yarn start --no-base-path`. The plugin is at
   http://localhost:5601/app/vulnmapper.

`yarn start` runs in `--dev` mode, which also loads
`config/opensearch_dashboards.dev.yml` from the dashboard checkout. That file
lives outside this repository; its full contents here are:

```yaml
# Development-only settings, loaded automatically by `yarn start` (--dev mode).
vulnmapper.backendDir: /home/ans/dev/Wazuh-Network-Mapper/backend
vulnmapper.graphPath: /home/ans/dev/Wazuh-Network-Mapper/data/graph.json
vulnmapper.pythonBin: /home/ans/dev/venv/bin/python
```

Type-check from the dashboard folder with
`node_modules/.bin/tsc -p plugins/vulnmapper/tsconfig.json --noEmit`.

The plugin's tests (`*.test.ts`, `*.test.tsx`) run with the dashboard's own
jest, from the dashboard folder:
`node_modules/.bin/jest --config plugins/vulnmapper/test/jest.config.js`.

They also run from this repository alone, with no dashboard checkout, from
`plugin/test/standalone/`:

```
npm install --ignore-scripts
npm test
```

That folder pins the packages to the versions OpenSearch Dashboards 2.19.3
locks, so the page snapshots match, and holds the dashboard's few unpublished
packages the code imports (`osd/README.md`). The `scan.test.ts` tests that
start a `#!/bin/sh` fake scanner, and the path tests that expect `/data/...`,
pass only on Linux or macOS, where the dashboard server runs.

## API

| Route | Purpose |
|---|---|
| `GET /api/vulnmapper/graph` | the current graph; file time in the `x-vulnmapper-graph-mtime` header |
| `POST /api/vulnmapper/scan` | start a scan; body `{ "community"?: string, "checkDefaultCommunities"?: boolean, "checkManagementPorts"?: boolean, "probeUnmanagedSnmp"?: boolean, "nmapUnmanaged"?: boolean, "replaceEmpty"?: boolean, "freshServiceScan"?: boolean, "skipWifiClients"?: boolean, "preempt"?: boolean }` (each switch defaults to its `vulnmapper.*` key); 409 if one is running. A scan whose crawl polled no device (its graph has a `crawl_empty` warning) fails and keeps the current map when that map has devices, unless `replaceEmpty` is true. `freshServiceScan` (with `nmapUnmanaged`) scans every host again instead of reusing a day-old nmap answer. `preempt` first stops a running automatic or scheduled scan (SIGTERM, SIGKILL after 10 s, its temp files discarded before the lock is freed; logged, not counted as failed); a running manual scan is never stopped and the answer is 409 |
| `GET /api/vulnmapper/nmap` | `{ available, version }`: whether nmap is on the PATH the scanner gets, and its version; cached for 60 s, `?refresh=true` checks again. `POST /api/vulnmapper/scan` refuses the nmap option (400) when it is missing |
| `GET /api/vulnmapper/scan/status` | `idle`, `running` or `failed`, with a message, `stage` (the stage the scanner last announced, while running), `seeds` (`vulnmapper.seeds`), `refining` (a completed scan's scanner is still fetching CVE records; when any arrive the files are rescored under the scan lock, then it turns false) and `defaults: { checkDefaultCommunities, checkManagementPorts, probeUnmanagedSnmp, nmapUnmanaged }` for the scan form |
| `GET /api/vulnmapper/liveness` | `{ enabled, intervalSeconds, checkedAt, nodes, graphMtime }`; `checkedAt` null and `nodes` empty when disabled or before the first pass; `graphMtime` is the graph file's modified time (null if there is none) |
| `GET /api/vulnmapper/files` | `{ graph, vulnerabilities, attackPaths }`: each file's modified time (null if absent). The browser polls it every 15 s while the tab is visible and re-reads whatever changed, so a scheduled or automatic scan, another analyst's rescore and a liveness recompute reach an open page; it also polls the scan status every 15 s while idle (1.5 s while a scan runs) |
| `GET /api/vulnmapper/attack-paths` | the computed `attack_paths.json` read from beside the graph; a missing file is returned as `{ metadata: { state: "absent" }, ... }` rather than an error |
| `GET /api/vulnmapper/vulnerabilities` | the full per-asset CVE list (`vulnerabilities.json`) read from beside the graph, plus `org` (from `vulnmapper.reportOrg`); a missing file is returned as `{ metadata: { state: "absent" }, cves: {}, hosts: {}, org }` rather than an error |
| `POST /api/vulnmapper/targets` | mark, re-rate or unmark one critical asset; body `{ "id": string, "importance": "high" \| "moderate" \| "low" \| null }` (null unmarks); updates `targets.json` beside the graph and runs `<pythonBin> -m vulnmapper.scoring.rescore --graph <graphPath>`, which rescores `graph.json` and `vulnerabilities.json` (importance is an OVSS input) from the cached threat data, never downloading, and recomputes `attack_paths.json` (with `--liveness <liveness.json>` when liveness is on); 409 while a scan or another update runs, with nothing saved |
| `GET /api/vulnmapper/placements` | the hosts placed by hand: `{ <host node id>: { through: <node id>, name } }`, `{}` when there are none |
| `POST /api/vulnmapper/placements` | place one host; body `{ "id": string, "through": string \| null }` (null clears it); 400 when either is not on the map; saved to `placements.json`, applied by the next scan |
| `GET /api/vulnmapper/schedule` | the scan schedule: `{ frequency, dailyHour, skipWifiClients, lastRun, nextRun, timeZone }` (`frequency` is `off`, `15m`, `30m`, `1h`, `3h`, `6h`, `12h` or `daily`; times are ISO, shown in the server's `timeZone`) |
| `POST /api/vulnmapper/reset` | reset the scan data (see "Reset scan data"); body `{ "confirm": "RESET", "history"?: boolean (false), "backup"?: boolean (true) }`; returns `{ removed: [names], backup: folder or null }`. 400 without RESET, 409 with the reason while something writes the files; if a file cannot be moved, those already moved are put back (500) |
| `POST /api/vulnmapper/schedule` | set the schedule; body `{ "frequency": ..., "dailyHour": 0-23, "skipWifiClients"?: boolean }` (left out: unchanged); saved atomically to `schedule.json` beside the graph and the timer re-armed. Scheduled scans run with every active check off and the SNMP credential from the server environment |
| `GET /api/vulnmapper/settings/nvd-key` | `{ source: "saved" \| "env" \| "none", savedAt }`: where the NVD key in use comes from; never the key |
| `POST /api/vulnmapper/settings/nvd-key` | save a key; body `{ "key": string }` (a 36-character UUID, else 400); written atomically to `nvd-key` beside the graph, mode 600; returns the status |
| `DELETE /api/vulnmapper/settings/nvd-key` | remove the saved key (the environment's, if any, is used again); returns the status |
| `POST /api/vulnmapper/settings/nvd-key/test` | one NVD request with the given key (body `{ "key"?: string }`), else the key a scan would use, in the `apiKey` header: `{ result: "valid" \| "invalid" \| "unreachable" }` |
| `GET /api/vulnmapper/history` | the scan history index (`history/index.json` beside the graph), newest first, at most 10: `{ id, time, trigger, files, counts, stages }` per scan; `[]` before the first |
| `GET /api/vulnmapper/history/{id}/changes` | `{ current, previous }`: that archived scan's `graph`, `vulns` and `attackPaths` and the previous scan's (`previous` null for the oldest); 404 for an id not in the index, 400 for one not in the id format |
| `GET /api/vulnmapper/recommendations` | the shared recommendations tracker (`recommendations.json`) read from beside the graph; a missing file is returned as `{ "statuses": {} }` rather than an error |
| `POST /api/vulnmapper/recommendations/status` | set one item's status; body `{ "key": string, "status": "open" \| "in_progress" \| "done" \| "accepted_risk", "affected"?: string[], "findings"?: number }`; updates `recommendations.json` beside the graph (`open` deletes the entry) and returns the updated file. `affected` (asset ids) and `findings` record what the item covered: a done or accepted-risk item is shown as "Reopened: N new" when a newer scan affects more assets or has more findings. Writes a local file only — it runs no scanner or process |

A scan runs `<pythonBin> -m vulnmapper` in `backendDir`, one at a time. The
graph file is replaced only when the scanner exits cleanly with valid JSON, so
a failed scan keeps the previous graph. `vulnerabilities.json` and
`attack_paths.json` (from `targets.json`) are written beside the graph and moved
into place only with it.

## Liveness (optional)

Two separate things, both off by default:

- **Liveness**: quick up/down checks, every interval, of the nodes already on
  the map; the map shows the result. It never scans the network for new
  things and never writes the graph.
- **Automatic rescan** (`autoRescan`): an optional full scan, started when a
  liveness pass sees something appear that is not on the map. A node going
  down is only shown as down; it does not start a scan.

Turn them on in `opensearch_dashboards.yml` (or the dev config):

```yaml
vulnmapper.liveness.enabled: true                  # default false
vulnmapper.liveness.intervalSeconds: 60            # default 60, at least 10
vulnmapper.liveness.missThreshold: 2               # default 2, at least 1
vulnmapper.liveness.agentMaxAgeSeconds: 30         # default 30, at least 10
vulnmapper.liveness.autoRescan: false              # default false: no automatic full scans
vulnmapper.liveness.minRescanIntervalSeconds: 120  # default 120, at least 60
# vulnmapper.liveness.path: /path/to/liveness.json # default: beside graphPath
```

Every interval the server runs `<pythonBin> -m vulnmapper.liveness` (skipped
while a scan runs) and saves the result to `liveness.json`; it never writes the
graph. The SNMP community of the last scan is passed through the environment
only, and tried before the server's SNMP settings. Endpoints with a Wazuh agent are checked by agent check-in when
`WAZUH_PASS` is in the dashboard server's environment (the same variable a
scan uses): a check-in older than `agentMaxAgeSeconds` is a miss, and a
disconnected agent is inactive at once. When the host's switch port goes down,
it is inactive at once: a check-in counts again only if it is later than the
moment the port was first seen down. Without `WAZUH_PASS` they are pinged.

When a pass sees something new (a switch port came up with nothing on the map
linked to it, or an active Wazuh agent that is not on the map) and
`autoRescan` is on, the server starts a scan the way the Scan settings page
does: never while one is running, and never sooner than
`minRescanIntervalSeconds` after the last scan started. A reason that an
automatic scan completed without clearing (an agent the scan does not collect,
say) is logged once and does not start another scan; only a new reason does.
After each failed automatic scan the interval doubles, up to an hour, and a
completed one resets it. The map reloads the graph by itself when the graph
file changes.

Wi-Fi clients of an access point are checked against the AP's client list
(a client that leaves it is inactive at once), and a wired host that ignores
ping is confirmed from its switch's MAC table.

An access point found by the scan (over CDP, for a Cisco AP) shows a Wi-Fi
icon; its clients hang off it on short teal dotted links, and the flyout
shows its client count, or for a client its SSID, access point and radio.

On the map, inactive devices stay on the canvas, dimmed. An offline host (its
Wazuh agent disconnected or never connected, or liveness reports it inactive)
is left out until the Status filter includes "Offline"; the tree then stands
it, greyed, to the right of the rest. The detail flyout shows a Liveness row, for example
"via Wazuh agent check-in, 8 s ago". The same offline rule leaves those hosts
out of the vulnerability report and the recommendations.

## Building the zip

Stop the development server first, then from this folder (inside the dashboard
checkout):

```
yarn build --opensearch-dashboards-version 2.19.3
```

The result is `build/vulnmapper-2.19.3.zip`. `scripts/send-plugin.sh` runs the
same build and copies the zip to the server; the version it builds for, and
the one `scripts/run.sh` runs, is set once in `scripts/osd-version.sh`.
Installing it into a Wazuh dashboard has not been tested yet.

## Known limitations

- **Device findings are potential.** They match the device's software
  version; whether the affected feature is in use on that device is not
  checked.
- **Scan state lives in server memory.** It resets when the dashboard server
  restarts.
