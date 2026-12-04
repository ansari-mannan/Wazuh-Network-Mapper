#!/bin/bash
# Remove the plugin from the Wazuh dashboard: the plugin, the marked block in
# opensearch_dashboards.yml (backed up first) and the systemd drop-in. The data
# (/var/lib/vulnmapper) and credentials (/etc/vulnmapper) stay unless --purge.
# Touches nothing outside our block, our drop-in and our folders.
#
#   sudo scripts/uninstall-wazuh.sh [--purge] [--dry-run] [--prefix DIR]
#
# The work is done by plugin-uninstall.sh, the standalone uninstaller users can
# download on its own, so the two cannot drift apart. -y because this name has
# never asked before acting.
exec bash "$(dirname "${BASH_SOURCE[0]}")/plugin-uninstall.sh" -y "$@"
