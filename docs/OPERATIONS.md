# Operations

Details for running the plugin on a server that the README leaves out.

## Install from a clone

`scripts/ntm-install.sh` installs from a release. To install a zip you built
yourself, build it on the development machine for the server's dashboard
version and copy it over:

```
OSD_VERSION=2.19.6 ./scripts/send-plugin.sh
```

The zip only installs into the exact dashboard version it was built for.
`scripts/send-plugin.sh` builds for 2.19.3 by default; Wazuh 4.14.8 runs 2.19.6.

On the Wazuh server, from a clone of this repository:

```
sudo scripts/install-wazuh.sh --env-from ~/.vulnmapper.env ~/vulnmapper-2.19.6.zip
```

It refuses a zip built for another dashboard version. It puts the scanner in
`/opt/vulnmapper`, the data in `/var/lib/vulnmapper` (`--import-data DIR`
copies an existing data folder in) and the credentials in
`/etc/vulnmapper/vulnmapper.env`, which a systemd drop-in passes to the
dashboard. It adds a marked `# BEGIN vulnmapper` block to
`opensearch_dashboards.yml` (after a backup), installs the plugin and restarts
the dashboard. If the dashboard does not answer within 5 minutes, it undoes
everything and prints the last lines of the journal. Running it again upgrades
in place and keeps the data and the credentials. `--dry-run` prints what it
would do.

Without `--env-from`, the credentials file starts as a copy of
`backend/.env.example`. Fill it in (plain `KEY=value` lines) and restart:

```
sudoedit /etc/vulnmapper/vulnmapper.env
sudo systemctl restart wazuh-dashboard
```

`sudo scripts/uninstall-wazuh.sh` removes the plugin, the block and the
drop-in, restarts the dashboard and waits for it. It keeps `/var/lib/vulnmapper`
and `/etc/vulnmapper` unless given `--purge`. It runs `scripts/plugin-uninstall.sh`
without the confirmation question. `scripts/test-wazuh-install.sh` checks both
scripts against a fake server, without root.

## Scheduled scans and the history

A schedule is kept in `schedule.json` beside the graph and survives dashboard
restarts. Scheduled scans take the SNMP credential from the server's
environment (`VULNMAPPER_SNMP_COMMUNITY`, `SNMP_COMMUNITIES`, `SNMP_COMMUNITY`
or the `SNMP_V3_*` variables), never from the scan form. When none is set they
fail with a message on Scan settings. Times are the server's local time. A
scheduled slot that finds a scan running is skipped and logged.

The history is kept in `history/` beside the graph. Like the graph, it holds MAC
addresses and serial numbers, so keep it out of version control (`.gitignore`
covers `data/history/` and `data/schedule.json`).

## Skipping Wi-Fi clients

On a site where phones and laptops come and go, "Skip Wi-Fi clients" on Scan
settings keeps them off the map. Access points are still scanned. The cost: a
Wi-Fi client is not checked, and attack paths that start from one are not
found; the Attack paths page says so. Scheduled scans have their own switch on
the Schedule tab. See [DECISIONS.md](DECISIONS.md), D11.

## Resetting the scan data

"Reset scan data", at the bottom of Scan settings, Run a scan, empties the map, the reports, the
liveness state and the recommendation statuses, and on request the scan
history. Critical assets, hosts placed by hand, the schedule, the saved NVD key, the caches and the
env file stay. See [DECISIONS.md](DECISIONS.md), D12.

Unless the backup is turned off, the old files are in
`/var/lib/vulnmapper/backups/reset-<UTC time>/` (`data/backups/` on a
development machine); the 3 newest are kept. To go back, with no scan running:

```
cd /var/lib/vulnmapper
sudo cp -a backups/reset-<UTC time>/. .
```

If the history was reset too and scans have run since, that also puts the old
`history/index.json` back; leave `history/` out of the copy to keep the new one.
The backups hold MAC addresses and serial numbers like the graph. An upgrade
and an uninstall leave them; an uninstall with `--purge` deletes them with the
data folder. Each reset writes one line to the dashboard log, with the user's
name when the security plugin gives it.

## Getting findings out

- **The vulnerability report**: Export on its page writes CSV, JSON or print/PDF,
  each with what changed since the scan before. The changes need two scans in the
  history (`history/`), so a reset that deletes it starts them again. The files hold
  host names and addresses; treat them like the graph.
- **A link to one device**: `/app/vulnmapper/topology?node=<node id>&tab=vulnerabilities`
  opens the map on it with its CVEs. The node id is in `graph.json` and in the
  JSON export.
- **Work for one asset**: Recommendations filtered by asset, with the filter in
  the URL.
- **Attack paths** are grouped by how an attacker gets in: an infected PC, an
  unmanaged host or a spare switch port. An empty spare-port group after shutting
  ports down (and a rescan) means that way in is closed.

## Which SNMP credential a device answered

A community typed in the scan form is tried first on every device, then the
server's SNMP settings. A device that answered only the server's is named in a
warning (the scan toast, the Overview and Scan settings), so a mistyped
community does not go unnoticed. The graph records only which of the two each
device answered (`metadata.snmp`), never the strings. Automatic and scheduled
scans use the server's settings only. See [DECISIONS.md](DECISIONS.md), D9.

## The NVD API key

The key can be saved on Scan settings (Credentials) instead of in the env file. It is stored
in `nvd-key` beside the graph (mode 600, gitignored as `data/nvd-key`), never
shown again, and takes precedence over `NVD_API_KEY` from the environment while
it is there. The installer keeps it; an uninstall with `--purge` removes it with
the data folder. See [DECISIONS.md](DECISIONS.md), D10.

## Refreshing the threat feeds by hand

On a slow link the daily KEV and EPSS download can time out during a scan. Fill
the cache outside a scan, as the dashboard user:

```
sudo -u wazuh-dashboard /opt/vulnmapper/venv/bin/python -m vulnmapper.scoring.feeds --refresh --cache-dir /var/lib/vulnmapper
```

`backend/README.md` (Threat feeds) also covers importing files downloaded
elsewhere.
