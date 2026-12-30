# Design decisions

Decisions on review items, agreed with the team before they were changed.

## Q3. Automatic rescan: off by default (was on)

`vulnmapper.liveness.autoRescan` now defaults to false. Liveness itself is
unchanged: with `vulnmapper.liveness.enabled` it still runs its quick up/down
checks every interval and the map shows them. What is now opt-in is the full
scan a liveness pass could start when it saw something appear that is not on
the map (a port coming up with nothing linked, a new Wi-Fi client, a Wazuh
agent missing from the graph). A full scan crawls every device, looks up
NVD and cve.org and may run nmap, which is a lot to start unasked; an owner
who wants the map to follow the network by itself sets `autoRescan: true`.

## D4. Liveness interval: default 60 s (was 10 s)

Each liveness pass starts a new Python process, which imports pysnmp,
networkx and requests; every 10 s that is a noticeable CPU load on the
dashboard server. `vulnmapper.liveness.intervalSeconds` now defaults to 60.
The minimum stays 10, so an owner who wants faster detection can still set
it. A long-lived liveness process was the other option; it was not taken.

## D3. TLS verification stays off by default, with a visible warning

The default is unchanged: Wazuh Manager API and Indexer calls skip
certificate verification unless `VULNMAPPER_VERIFY_TLS=1` or a
`*_CA_BUNDLE` is set, because the lab's certificates are self-signed. A live
scan now adds a `tls_unverified` warning to `metadata.warnings`, naming each
service it did not verify, so the gap is visible outside a lab instead of
silent. Since it is the lab default, the Overview shows it as a small info
note the user can dismiss (remembered in the browser, per kind of note), and
Scan settings lists it permanently under "Connection security".

## D6. CI runs the backend tests

`.github/workflows/backend-tests.yml` runs on every push and pull request:
Python 3.12, `backend/requirements.txt` plus pytest, then `pytest` and
`python -m unittest discover -s tests` (the two runners the project uses).
It needs no secret and the tests never reach the network. The plugin's Jest
suite needs an OpenSearch Dashboards checkout and is not run in CI.

## D7. The Wazuh Overview card comes from our plugin, not a patch to Wazuh's

Wazuh's Overview page builds its module cards from a list compiled into
Wazuh's own plugin. Changing that list would mean patching Wazuh's bundle,
which every Wazuh upgrade overwrites and which we would have to rebuild for
each version. Instead our plugin's browser side (`public/wazuhCard.ts`)
watches the page while Wazuh's `wz-home` app is open, finds the section by the
name in its header, copies one of Wazuh's cards there (so it looks the same),
puts our icon and text in it and appends it after Wazuh's cards. If Wazuh
re-renders the section the card is put back; if the section or a card to copy
is not there within 10 s it gives up with one console.debug line and the page
is left as Wazuh drew it. The cost: it depends on Wazuh 4.14's markup (an
OuiCard per section, the name in its beta badge); a Wazuh release that
changes it silently loses the card, which the menu entry (Security) and the
home-page card still cover. The section is a setting,
`vulnmapper.wazuhCard.section`.

## D8. File layout on the Wazuh server

The scanner and its venv go in `/opt/vulnmapper` (root-owned; the service
user only reads it), everything the scanner writes (graph, caches, history,
schedule) in `/var/lib/vulnmapper` (owned by `wazuh-dashboard`, 750), and the
credentials in `/etc/vulnmapper/vulnmapper.env` (root:wazuh-dashboard, 640).
The dashboard gets the credentials through a systemd drop-in
(`EnvironmentFile=`) rather than `opensearch_dashboards.yml`, which holds
only our non-secret settings in a marked block, so the yml can be shared or
backed up without leaking anything and the uninstall can remove exactly what
the install added. Nothing is under a home folder, because the dashboard runs
as a system user.

## D9. A typed SNMP community comes first, and a fallback is shown

The crawl always tried the community typed in the scan form before the
server's SNMP settings, but nothing said which one a device answered, so a
mistyped community silently worked through the environment's and looked as if
the environment file had priority. The order stays (typed, then the server's,
for the scan and the liveness passes; automatic and scheduled scans use the
server's only) and each polled device now records the source it answered as a
label, `entered` or `server`, in `metadata.snmp`. When a community was typed
and any device answered only the server's, an `snmp_fallback` warning names
those devices in the scan toast, on the Overview (not dismissible for that
scan) and on Scan settings. No extra SNMP request is sent: the next credential
is tried only on a device that did not answer the one before, as before.

## D10. The NVD API key can be saved from Scan settings

Setting `NVD_API_KEY` meant editing `/etc/vulnmapper/vulnmapper.env` and
restarting the dashboard. The key can now be saved on Scan settings: the
plugin writes it to `nvd-key` beside the graph (atomic, mode 600, owned by the
service user) and passes it as `NVD_API_KEY` in the environment of the
scanner and the rescore it spawns, never in argv. A saved key beats the
environment's; removing it brings the environment's back. The key never goes
back to the browser, into a log or an API response: the page shows only where
the key comes from, and "Test key" makes one NVD request and reports valid,
invalid or unreachable. The file lives with the data, so the installer keeps
it and `uninstall --purge` removes it.

## D11. Wi-Fi clients can be left out of a scan, and the pages say so

On a busy site the phones on the access points change with every scan and
crowd the map. "Skip Wi-Fi clients" (`--skip-wifi-clients`, off by default)
leaves the access points in and their clients out. Not reading the client table
is not enough: the switch behind an access point learns the clients' MACs on
that port, and they would come back as wired hosts, so unknown MACs on an
access point's port are left out as well. The cost is a real wired machine
plugged into an access point's second port, which is then missing.

Leaving hosts out hides attack paths that start from them, so the graph records
it and every page it affects carries a note. It is a note, not a warning: the
owner chose it. The schedule has its own switch, because a manual scan with
the clients in should not change what the schedule does. An automatic rescan
follows the graph it replaces, and liveness ignores client lists for such a
graph; otherwise every phone would look new and start a rescan.

## D12. Reset scan data moves the files, and keeps what the owner set up

Starting over meant deleting files by hand on the server, knowing which. The
reset takes only what scans and the pages about them produced. Critical
assets, the schedule and the NVD key are the owner's work, and the caches only
make the next scan faster, so they stay. The scan history is asked about, off
by default.

The files are renamed into one folder first, with or without a backup, so a
failure half way can put them back and no page sees half a scan. The backup is
on by default and the 3 newest are kept, so it does not grow without end. RESET
must be typed, and the server checks the word too. It holds the scan lock and is
refused, not queued, while anything writes the files. A liveness pass in
progress is not a reason to refuse (there is one every interval): it finds the
graph gone and saves nothing.

## D13. A host behind NAT is placed by registerIP, or by hand

A switch never sees the MAC of a host behind NAT, so its tables cannot place it.
What would is the address the manager sees the agent connect from. Read in the
source of Wazuh 4.14, that address is not exposed as such:

- `ip` (Manager API, `/agents`) is what the agent reads off its own socket and
  sends in its keepalive (`client-agent/notify.c`): the private address. The API
  documentation's wording, "IP where the agent communicates with the manager",
  suggests otherwise.
- The connection's real source address is used by `remoted` and written only to
  a debug line in `ossec.log`. It is in neither wazuh-db nor the indexer.
- `registerIP` is `any` by default. When the agent was enrolled with an address
  (authd's `<use_source_ip>yes</use_source_ip>`, or added by hand with one), it
  is that address, and `remoted` refuses the agent from any other. Then it is
  the address the agent connects from.

So a single address in `registerIP` that differs from `ip` and belongs to exactly
one other node places the host behind it. With the default `any` nothing is
guessed, and the drawer's Connected through is the way. Turning `use_source_ip`
on only affects agents enrolled afterwards, and locks each one to its address, so
it does not suit agents whose address changes; we do not recommend it for this.
