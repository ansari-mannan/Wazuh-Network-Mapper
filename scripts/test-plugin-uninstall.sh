#!/bin/bash
# Checks plugin-uninstall.sh against fake Wazuh servers in a temporary folder:
# installed, partly installed, not installed, --purge, the confirmation, the help,
# that uninstall-wazuh.sh gives the same result, and that its copies of the
# wazuh-lib.sh helpers still match. A real run (not --dry-run) goes against a fake
# root with fake sudo, systemctl, curl and journalctl on PATH.
# No root, no Wazuh needed:  scripts/test-plugin-uninstall.sh
# shellcheck disable=SC2016,SC2034,SC1090,SC1091,SC2329,SC2031 # the checks are single-quoted on purpose: check() evals them
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PU="$HERE/plugin-uninstall.sh"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
FAILS=0
ok() { printf 'ok    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; FAILS=$((FAILS + 1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

ORIG="$T/original.yml"
printf 'server.host: 0.0.0.0\nserver.port: 443\n\nuiSettings.overrides.defaultRoute: /app/wz-home\n' > "$ORIG"

# fake KIND: a new fake server in $F. full = everything install-wazuh.sh leaves;
# block = only the yml block, with another drop-in beside where ours would be;
# none = Wazuh alone; leftovers = what an uninstall without --purge leaves
fake() {
  F="$(mktemp -d -p "$T")"
  YML="$F/etc/wazuh-dashboard/opensearch_dashboards.yml"
  DROPIN_DIR="$F/etc/systemd/system/wazuh-dashboard.service.d"
  mkdir -p "$F/usr/share/wazuh-dashboard/plugins/wazuh" "$(dirname "$YML")"
  cp "$ORIG" "$YML"
  case "$1" in
    full|block)
      printf '\n# BEGIN vulnmapper (managed by ntm-install.sh; nothing secret here)\nvulnmapper.graphPath: /var/lib/vulnmapper/graph.json\n# END vulnmapper\n' >> "$YML" ;;
  esac
  case "$1" in
    full)
      mkdir -p "$F/usr/share/wazuh-dashboard/plugins/vulnmapper" "$DROPIN_DIR" "$F/opt/vulnmapper/backend"
      echo '[Service]' > "$DROPIN_DIR/vulnmapper.conf" ;;
    block)
      mkdir -p "$DROPIN_DIR"
      echo '[Service]' > "$DROPIN_DIR/other.conf" ;;
  esac
  case "$1" in
    full|leftovers)
      mkdir -p "$F/var/lib/vulnmapper" "$F/etc/vulnmapper"
      mkdir -p "$F/var/lib/vulnmapper/backups/reset-2026-12-30T09-00-00-000Z"   # Reset scan data's
      echo '{}' > "$F/var/lib/vulnmapper/graph.json"
      echo 'WAZUH_PASS=x' > "$F/etc/vulnmapper/vulnmapper.env" ;;
  esac
}
listing() { (cd "$F" && find . -printf '%p %s %m\n' | sort); }
pu() { bash "$PU" --dry-run --prefix "$F" "$@"; }
# tty INPUT ARGS...: pu on a pseudo-terminal (script), typing INPUT; without -y
# the script stops early when stdin is not a terminal
tty() {
  local rc
  printf '%b' "$1" | script -qec "$(printf '%q ' bash "$PU" --dry-run --prefix "$F" "${@:2}")" /dev/null > "$T/tty.raw" 2>&1
  rc=$?
  tr -d '\r' < "$T/tty.raw"
  return "$rc"
}

# installed: everything goes, data and credentials stay
fake full
before="$(listing)"
pu -y > "$T/full.out" 2>&1
check "installed: succeeds" '[ $? -eq 0 ] || { cat "$T/full.out"; false; }'
check "installed: the dry run changes nothing" '[ "$(listing)" = "$before" ]'
check "installed: the plugin goes first, as the dashboard user" '[ "$(grep -m1 "would run" "$T/full.out")" = "$(grep "would run: sudo -u wazuh-dashboard .*opensearch-dashboards-plugin remove vulnmapper" "$T/full.out")" ]'
check "installed: the config is backed up" 'grep -q "would run: cp -p .*opensearch_dashboards.yml .*opensearch_dashboards.yml.vulnmapper-.*\.bak" "$T/full.out"'
patch -s -o "$T/full.yml" "$YML" < "$T/full.out"
check "installed: only the block leaves the config" 'cmp -s "$T/full.yml" "$ORIG"'
# a dry run leaves the drop-in in place, so it never gets to the rmdir; the real run below checks that
check "installed: the drop-in goes" 'grep -q "would run: rm -f .*/vulnmapper.conf" "$T/full.out"'
check "installed: reload, restart, then wait" 'grep -A2 "daemon-reload" "$T/full.out" | grep -q "systemctl restart wazuh-dashboard" && grep -q "Would wait up to 5 minutes" "$T/full.out"'
check "installed: /opt/vulnmapper goes" 'grep -q "would run: rm -rf .*/opt/vulnmapper$" "$T/full.out"'
check "installed: data and credentials stay" '! grep -q "rm -rf .*\(/var/lib/vulnmapper\|/etc/vulnmapper\)" "$T/full.out" && grep -q "Kept the data in" "$T/full.out"'
check "installed: the backups of Reset scan data are left alone" '! grep -q backups "$T/full.out"'
check "installed: status lines are timestamped" 'grep -Eq "^[0-9]{2}/[0-9]{2}/[0-9]{4} [0-9:]{8} INFO: Removing the plugin$" "$T/full.out"'
check "installed: Wazuh and packages are left alone" '! grep -E "would run: .*(apt|dnf|yum|plugins/wazuh|rm -rf .*/usr/share)" "$T/full.out"'

pu -y --purge > "$T/purge.out" 2>&1
check "--purge: removes data and credentials" '[ $? -eq 0 ] && grep -q "would run: rm -rf .*/var/lib/vulnmapper .*/etc/vulnmapper" "$T/purge.out" && grep -q "with its data and credentials" "$T/purge.out"'

# uninstall-wazuh.sh is the same uninstaller, without the question
same() { sed -E 's/^[0-9/]+ [0-9:]+ //; s/vulnmapper-[0-9-]+\.bak/vulnmapper-X.bak/g' "$1"; }
for opts in "" "--purge"; do
  # shellcheck disable=SC2086 # opts is one flag or none
  bash "$HERE/uninstall-wazuh.sh" --dry-run --prefix "$F" $opts > "$T/a.out" 2>&1; ra=$?
  # shellcheck disable=SC2086
  pu -y $opts > "$T/b.out" 2>&1; rb=$?
  check "uninstall-wazuh.sh ${opts:-(no flags)} matches plugin-uninstall.sh -y" '[ "$ra" = "$rb" ] && [ "$(same "$T/a.out")" = "$(same "$T/b.out")" ]'
done

# partly installed: the block only, and someone else's drop-in in the folder
fake block
pu -y > "$T/part.out" 2>&1
check "partly installed: succeeds" '[ $? -eq 0 ]'
check "partly installed: no plugin to remove" '! grep -q "opensearch-dashboards-plugin remove" "$T/part.out"'
patch -s -o "$T/part.yml" "$YML" < "$T/part.out"
check "partly installed: the block goes" 'cmp -s "$T/part.yml" "$ORIG"'
check "partly installed: another drop-in and its folder stay" '! grep -q "rm -f .*\.conf\|rmdir" "$T/part.out"'
check "partly installed: still restarts" 'grep -q "would run: systemctl restart wazuh-dashboard" "$T/part.out"'
bash "$HERE/uninstall-wazuh.sh" --dry-run --prefix "$F" > "$T/a.out" 2>&1
check "partly installed: uninstall-wazuh.sh matches" '[ "$(same "$T/a.out")" = "$(same "$T/part.out")" ]'

# not installed
fake none
tty '' > "$T/none.out"
check "not installed: says so and exits 0 without asking" '[ $? -eq 0 ] && grep -q "not installed here; nothing to do" "$T/none.out" && ! grep -q "would run\|Continue" "$T/none.out"'
tty '' --purge > "$T/none.out"
check "not installed, --purge, nothing left: exits 0" '[ $? -eq 0 ] && grep -q "not installed here" "$T/none.out"'
bash "$HERE/uninstall-wazuh.sh" --dry-run --prefix "$F" > "$T/a.out" 2>&1
pu -y > "$T/b.out" 2>&1
check "not installed: uninstall-wazuh.sh matches" '[ "$(same "$T/a.out")" = "$(same "$T/b.out")" ]'
fake leftovers
pu -y > "$T/left.out" 2>&1
check "leftovers without --purge: nothing to do" '[ $? -eq 0 ] && grep -q "not installed here" "$T/left.out"'
pu -y --purge > "$T/left.out" 2>&1
check "leftovers with --purge: only they go, no restart" '[ $? -eq 0 ] && grep -q "would run: rm -rf .*/var/lib/vulnmapper .*/etc/vulnmapper" "$T/left.out" && ! grep -q "systemctl\|Would wait" "$T/left.out"'

# the question
fake full
before="$(listing)"
tty 'n\n' > "$T/no.out"
check "answering no stops before any change" '[ $? -ne 0 ] && grep -q "Cancelled. Nothing was changed." "$T/no.out" && ! grep -q "would run" "$T/no.out"'
check "the plan names what goes and what stays" 'grep -q "the vulnmapper plugin" "$T/no.out" && grep -q "BEGIN vulnmapper\" block" "$T/no.out" && grep -q "drop-in" "$T/no.out" && grep -q "scanner in .*/opt/vulnmapper" "$T/no.out" && grep -q "credentials in .*/etc/vulnmapper stay" "$T/no.out"'
tty 'y\n' > "$T/yes.out"
check "answering y goes ahead" '[ $? -eq 0 ] && grep -q "opensearch-dashboards-plugin remove" "$T/yes.out"'
tty 'n\n' --purge > "$T/pq.out"
check "--purge says plainly that data and credentials are deleted" 'grep -q "DELETED as well. This cannot be undone." "$T/pq.out" && grep -q "scan data in .*/var/lib/vulnmapper" "$T/pq.out"'
pu < /dev/null > "$T/eof.out" 2>&1
check "with no terminal it stops at once and points to -y" '[ $? -ne 0 ] && grep -q "Download the script and run it with" "$T/eof.out" && grep -q "pass -y" "$T/eof.out" && ! grep -q "would run\|This will remove" "$T/eof.out"'
bash -s -- --dry-run --prefix "$F" < "$PU" > "$T/pipe.out" 2>&1
check "curl | bash stops cleanly" '[ $? -ne 0 ] && grep -q "no terminal to ask on (curl | bash?)" "$T/pipe.out" && ! grep -q "would run" "$T/pipe.out"'
pu -y < /dev/null > "$T/eofy.out" 2>&1
check "with -y no terminal is needed" '[ $? -eq 0 ] && grep -q "opensearch-dashboards-plugin remove" "$T/eofy.out"'
check "nothing changed through all that" '[ "$(listing)" = "$before" ]'

# help and flags
for h in -h --help -help; do
  bash "$PU" "$h" > "$T/help.out" 2>&1
  check "$h prints the help" '[ $? -eq 0 ] && grep -q "^Usage: sudo bash plugin-uninstall.sh" "$T/help.out" && grep -q "^Examples:" "$T/help.out"'
done
missing=""
for f in $(grep -oE "^ +(-[a-z]|--?[a-z-]+)(\|--?[a-z-]+)*\)" "$PU" | tr -d " )" | tr "|" " "); do
  grep -qE -- "(^| )$f( |,|$)" "$T/help.out" || missing="$missing $f"
done
check "the help names every flag it takes" '[ -z "$missing" ] || { echo "missing:$missing"; false; }'
bash "$PU" --bogus > "$T/bogus.out" 2>&1
check "an unknown flag prints the usage and exits 2" '[ $? -eq 2 ] && grep -q "Unknown option --bogus" "$T/bogus.out" && grep -q "^Usage:" "$T/bogus.out"'
if [ "$(id -u)" != 0 ]; then
  bash "$PU" -y --prefix "$F" > "$T/root.out" 2>&1
  check "a real run needs root" '[ $? -ne 0 ] && grep -q "Run this with sudo" "$T/root.out"'
fi

# the copies of wazuh-lib.sh's helpers and settings have not drifted
NAMES="set_paths say run yml_without_block write_yml backup_yml plugin_installed dashboard_port remove_plugin need_root"
VARS="SVC BEGIN_MARK END_MARK OPT_REAL DATA_REAL ENV_REAL"
# shellcheck disable=SC2086
lib="$(. "$HERE/wazuh-lib.sh"; declare -f $NAMES; declare -p $VARS)"
# shellcheck disable=SC2086
ours="$(. "$PU"; declare -f $NAMES; declare -p $VARS)"
check "the helpers match wazuh-lib.sh" '[ "$lib" = "$ours" ] || { diff <(echo "$lib") <(echo "$ours"); false; }'

# the health check uses the dashboard's own port
fake full
sed -i 's/^server.port: 443$/# server.port: 9999\nserver.port: 8443  # moved/' "$YML"
pu -y > "$T/port.out" 2>&1
check "the health check reads server.port, not a comment" 'grep -q "answer on https://127.0.0.1:8443/api/status" "$T/port.out"'
sed -i '/server.port/d' "$YML"
pu -y > "$T/port.out" 2>&1
check "with no server.port it uses 443" 'grep -q "answer on https://127.0.0.1:443/api/status" "$T/port.out"'

# a real run against a fake root: fake tools, sleep skipped by the sourced copy
mkdir "$T/bin"
for tool in sudo systemctl curl journalctl; do
  cat > "$T/bin/$tool" <<'EOF'
#!/bin/bash
case "$(basename "$0") $*" in
  "sudo -u wazuh-dashboard "*" remove vulnmapper") rm -r "$FAKE_ROOT/usr/share/wazuh-dashboard/plugins/vulnmapper" ;;
  "systemctl is-active"*) [ "${FAKE_UP:-1}" = 1 ] ;;
  "systemctl "*) echo "$*" >> "$FAKE_ROOT/systemctl.log" ;;
  "curl "*) echo "$*" >> "$FAKE_ROOT/curl.log"; printf 401 ;;
  "journalctl "*) echo "journal: dashboard failed to start" ;;
esac
EOF
  chmod +x "$T/bin/$tool"
done
real() { ( PATH="$T/bin:$PATH" FAKE_ROOT="$F"; . "$PU"; sleep() { :; }; ROOT="$F" YES=1 PURGE="${2:-0}"; export FAKE_ROOT FAKE_UP="$1"; main ); }
fake full
real 1 > "$T/real.out" 2>&1
check "real run: succeeds when the dashboard comes back" '[ $? -eq 0 ] || { cat "$T/real.out"; false; }'
check "real run: the config is back to the original" 'cmp -s "$YML" "$ORIG"'
check "real run: a backup of the config is kept" 'ls "$YML".vulnmapper-*.bak > /dev/null 2>&1 && grep -q "BEGIN vulnmapper" "$YML".vulnmapper-*.bak'
check "real run: plugin, drop-in folder and /opt are gone" '[ ! -e "$F/usr/share/wazuh-dashboard/plugins/vulnmapper" ] && [ ! -e "$DROPIN_DIR" ] && [ ! -e "$F/opt/vulnmapper" ]'
check "real run: Wazuh's own plugin, data and credentials stay" '[ -d "$F/usr/share/wazuh-dashboard/plugins/wazuh" ] && [ -f "$F/var/lib/vulnmapper/graph.json" ] && [ -f "$F/etc/vulnmapper/vulnmapper.env" ]'
check "real run: reloaded and restarted" '[ "$(cat "$F/systemctl.log")" = "$(printf "daemon-reload\nrestart wazuh-dashboard")" ]'
fake full
sed -i 's/^server.port: 443$/server.port: 5601/' "$YML"
real 1 > /dev/null 2>&1
check "real run: asks the dashboard on its own port" 'grep -q "https://127.0.0.1:5601/api/status" "$F/curl.log" && ! grep -q ":443/" "$F/curl.log"'
fake full
real 0 > "$T/down.out" 2>&1
check "real run: a dashboard that stays down fails with the journal" '[ $? -ne 0 ] && grep -q "did not come back within 5 minutes" "$T/down.out" && grep -q "nothing to roll back" "$T/down.out" && grep -q "journal: dashboard failed to start" "$T/down.out"'
check "real run: it was still removed" '[ ! -e "$F/opt/vulnmapper" ] && cmp -s "$YML" "$ORIG"'
fake full
real 1 1 > "$T/rpurge.out" 2>&1
check "real run --purge: data and credentials go too" '[ $? -eq 0 ] && [ ! -e "$F/var/lib/vulnmapper" ] && [ ! -e "$F/etc/vulnmapper" ]'

if command -v shellcheck > /dev/null; then
  check "shellcheck" 'shellcheck -x "$PU" "$HERE/uninstall-wazuh.sh" "$0"'
else
  printf 'skip  shellcheck (not installed)\n'
fi

if [ "$FAILS" != 0 ]; then echo "$FAILS failed"; exit 1; fi
echo "all passed"
