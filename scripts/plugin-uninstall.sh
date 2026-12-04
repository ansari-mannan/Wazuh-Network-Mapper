#!/bin/bash
# Remove the Network Topology Mapper from a Wazuh server: the plugin, the marked
# block in opensearch_dashboards.yml (backed up first), the systemd drop-in and
# /opt/vulnmapper, then restart the dashboard and wait for it to come back. The
# data (/var/lib/vulnmapper) and credentials (/etc/vulnmapper) stay unless
# --purge. Wazuh itself and the system packages are never touched.
#
# One file that sources and downloads nothing, so it works with no release, no
# network and no clone:
#   curl -sO https://raw.githubusercontent.com/ansari-mannan/Wazuh-Network-Mapper/main/scripts/plugin-uninstall.sh
#   sudo bash plugin-uninstall.sh
#
# scripts/uninstall-wazuh.sh runs this file, so there is one uninstaller. The
# helpers below are copies of wazuh-lib.sh's; scripts/test-plugin-uninstall.sh
# checks that they still match.
set -u
set -o pipefail

SVC=wazuh-dashboard
BEGIN_MARK="# BEGIN vulnmapper"
END_MARK="# END vulnmapper"
OPT_REAL=/opt/vulnmapper
DATA_REAL=/var/lib/vulnmapper
ENV_REAL=/etc/vulnmapper/vulnmapper.env
MAIN_LOG=/var/log/ntm-install.log

DRY_RUN=0 ROOT="" PURGE=0 YES=0 LOG=/dev/null

usage() {
  cat <<'EOF'
Usage: sudo bash plugin-uninstall.sh [options]

Removes the vulnmapper plugin, its block in opensearch_dashboards.yml, its
systemd drop-in and /opt/vulnmapper, then restarts the Wazuh dashboard.

  --purge           also delete the scan data (/var/lib/vulnmapper) and the
                    credentials (/etc/vulnmapper)
  --dry-run         print what would be done, change nothing
  --prefix DIR      treat DIR as / (for tests)
  -y                do not ask for confirmation
  -h, --help, -help this text

Examples:
  sudo bash plugin-uninstall.sh                remove it, keep data and credentials
  sudo bash plugin-uninstall.sh --purge -y     remove everything, without asking
  bash plugin-uninstall.sh --dry-run           see what it would do
EOF
}

# shellcheck disable=SC2034 # the same set as wazuh-lib.sh, which the test compares
set_paths() {
  OSD="$ROOT/usr/share/wazuh-dashboard"
  YML="$ROOT/etc/wazuh-dashboard/opensearch_dashboards.yml"
  OPT="$ROOT$OPT_REAL"
  DATA="$ROOT$DATA_REAL"
  ENVDIR="$ROOT/etc/vulnmapper"
  ENVF="$ROOT$ENV_REAL"
  DROPIN_DIR="$ROOT/etc/systemd/system/$SVC.service.d"
  DROPIN="$DROPIN_DIR/vulnmapper.conf"
  PLUGIN_TOOL="$OSD/bin/opensearch-dashboards-plugin"
}

say() { printf '%s\n' "$*"; }

# run CMD...: runs it, or under --dry-run prints it
run() {
  if [ "$DRY_RUN" = 1 ]; then
    printf 'would run:'; printf ' %q' "$@"; printf '\n'
  else
    "$@"
  fi
}

# yml_without_block FILE: FILE's text without our marked block and the one
# blank line the install puts before it
yml_without_block() {
  awk -v b="$BEGIN_MARK" -v e="$END_MARK" '
    index($0, b) == 1 { blank = 0; skip = 1; next }
    skip { if (index($0, e) == 1) skip = 0; next }
    blank { print ""; blank = 0 }
    $0 == "" { blank = 1; next }
    { print }
    END { if (blank) print "" }' "$1"
}

# write_yml NEWFILE: puts NEWFILE's text into the dashboard config, keeping the
# config's owner and mode (cat, not mv); under --dry-run prints the diff
write_yml() {
  if [ "$DRY_RUN" = 1 ]; then
    say "would change $YML:"
    diff -u --label "$YML" --label "$YML (new)" "$YML" "$1" || true
  else
    cat "$1" > "$YML"
  fi
}

# backup_yml: a timestamped copy beside the config, its path in BACKUP
backup_yml() {
  BACKUP="$YML.vulnmapper-$(date +%Y%m%d-%H%M%S).bak"
  run cp -p "$YML" "$BACKUP"
}

plugin_installed() { [ -d "$OSD/plugins/vulnmapper" ]; }

# dashboard_port: the "server.port: N" line of the dashboard config, else 443
dashboard_port() {
  local port
  port="$(sed -n 's/^server\.port:[[:space:]]*\([0-9]\{1,5\}\)[[:space:]]*\(#.*\)\{0,1\}$/\1/p' "$YML" 2>/dev/null | tail -n 1)"
  printf '%s\n' "${port:-443}"
}

remove_plugin() {
  if plugin_installed; then
    run sudo -u "$SVC" "$PLUGIN_TOOL" remove vulnmapper
  fi
}

need_root() {
  if [ "$DRY_RUN" != 1 ] && [ "$(id -u)" != 0 ]; then
    say "Run this with sudo." >&2
    exit 1
  fi
}

log() { printf '%s %s: %s\n' "$(date '+%d/%m/%Y %H:%M:%S')" "$1" "$2"; }

has_block() { [ -f "$YML" ] && grep -q "^$BEGIN_MARK" "$YML"; }

installed() { plugin_installed || has_block || [ -f "$DROPIN" ] || [ -d "$OPT" ]; }

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --purge) PURGE=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      --prefix) [ $# -ge 2 ] || { usage >&2; exit 2; }; ROOT="$2"; shift 2 ;;
      -y) YES=1; shift ;;
      -h|--help|-help) usage; exit 0 ;;
      *) printf 'Unknown option %s\n\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
  done
}

show_plan() {
  say "This will remove:"
  plugin_installed && say "  - the vulnmapper plugin from the Wazuh dashboard"
  has_block && say "  - the \"$BEGIN_MARK\" block in $YML (a backup is kept beside it)"
  [ -f "$DROPIN" ] && say "  - the systemd drop-in $DROPIN"
  [ -d "$OPT" ] && say "  - the scanner in $OPT"
  installed && say "and restart $SVC."
  if [ "$PURGE" = 1 ]; then
    say "With --purge, the scan data in $DATA and the credentials in $ENVDIR are"
    say "DELETED as well. This cannot be undone."
  else
    say "The scan data in $DATA and the credentials in $ENVDIR stay."
  fi
}

confirm() {
  [ "$YES" = 0 ] || return 0
  local answer
  if ! read -r -p "Continue? [y/N] " answer; then
    log ERROR "No answer (no terminal?); pass -y to run without asking. Nothing was changed." >&2
    exit 1
  fi
  case "$answer" in
    y|Y|yes|Yes|YES) ;;
    *) log INFO "Cancelled. Nothing was changed."; exit 1 ;;
  esac
}

# up when the service runs and the API answers (401 when a sign-in is needed)
wait_healthy() {
  local code url
  url="https://127.0.0.1:$(dashboard_port)/api/status"
  if [ "$DRY_RUN" = 1 ]; then
    log INFO "Would wait up to 5 minutes for $SVC to answer on $url"
    return 0
  fi
  for _ in $(seq 1 60); do
    if systemctl is-active --quiet "$SVC"; then
      code="$(curl -sk -o /dev/null -m 10 -w '%{http_code}' "$url")"
      case "$code" in 200|401) return 0 ;; esac
    fi
    sleep 5
  done
  return 1
}

main() {
  set_paths
  local had_plugin=0
  installed && had_plugin=1
  # leftovers of an earlier uninstall are still worth a --purge
  if [ "$had_plugin" = 0 ] && { [ "$PURGE" = 0 ] || { [ ! -d "$DATA" ] && [ ! -d "$ENVDIR" ]; }; }; then
    log INFO "vulnmapper is not installed here; nothing to do."
    return 0
  fi
  show_plan
  confirm

  if [ "$had_plugin" = 1 ]; then
    # the plugin first: config keys without their plugin would stop the dashboard
    log INFO "Removing the plugin"
    remove_plugin

    if has_block; then
      log INFO "Removing the vulnmapper block from $YML"
      TMP="$(mktemp)"
      trap 'rm -f "$TMP"' EXIT
      yml_without_block "$YML" > "$TMP"
      backup_yml
      write_yml "$TMP"
    fi

    if [ -f "$DROPIN" ]; then
      run rm -f "$DROPIN"
      [ -n "$(ls -A "$DROPIN_DIR" 2>/dev/null)" ] || run rmdir "$DROPIN_DIR"
    fi
    run systemctl daemon-reload
    log INFO "Restarting $SVC"
    run systemctl restart "$SVC"
    run rm -rf "$OPT"
  fi

  if [ "$PURGE" = 1 ]; then
    run rm -rf "$DATA" "$ENVDIR"
  fi

  if [ "$had_plugin" = 1 ] && ! wait_healthy; then
    log ERROR "$SVC did not come back within 5 minutes. vulnmapper is removed, so there is nothing to roll back; check the dashboard (systemctl status $SVC). Last 50 lines of its journal:" >&2
    journalctl -u "$SVC" -n 50 --no-pager >&2
    return 1
  fi

  if [ "$PURGE" = 1 ]; then
    log INFO "Removed vulnmapper with its data and credentials."
  else
    log INFO "Removed vulnmapper. Kept the data in $DATA and the credentials in $ENVDIR (--purge removes them)."
  fi
}

# the test sources this file to compare the helpers with wazuh-lib.sh
if [ "${BASH_SOURCE[0]:-$0}" = "$0" ]; then
  parse_args "$@"
  # curl ... | bash: stdin is the script, so the question could never be answered
  if [ "$YES" = 0 ] && [ ! -t 0 ]; then
    say "There is no terminal to ask on (curl | bash?). Download the script and run it with" >&2
    say "sudo bash plugin-uninstall.sh, or pass -y to remove without asking." >&2
    exit 1
  fi
  need_root
  # a dry run by a normal user cannot write there, and that is no reason to stop
  if { touch "$MAIN_LOG" && chmod 600 "$MAIN_LOG"; } 2>/dev/null; then
    LOG="$MAIN_LOG"
  elif [ "$DRY_RUN" != 1 ]; then
    say "cannot write $MAIN_LOG" >&2
    exit 1
  fi
  main 2>&1 | tee -a "$LOG"
  exit "${PIPESTATUS[0]}"
fi
