#!/bin/bash
# muse-watch.sh - one command to run Meta Muse (/Applications/Muse.app, com.meta.endo)
# under full activity recording: EndpointSecurity syscalls for its whole process tree,
# every process created on the machine, DNS lookups, per-connection byte counters,
# TCC + login-item registrations, user-level socket/file polling, and its unified log.
#
# Usage (from anywhere, typically from ~):
#   ~/muse-watch/muse-watch.sh              # record 5 minutes
#   ~/muse-watch/muse-watch.sh 900          # record 15 minutes
#   ~/muse-watch/muse-watch.sh 300 --terminate   # also quit Muse afterwards
#
# It self-elevates once with sudo (EndpointSecurity + tcpdump require root) and then
# launches the GUI app *as you*, not as root, so permissions/behaviour stay realistic.
#
# Logs: ~/.logs/muse/<timestamp>/ - one directory per run, nothing is ever overwritten.
#        ~/.logs/muse/latest symlinks to the newest run; ~/.logs/muse/runs.log indexes them.
#        (Override the root with MUSE_LOG_DIR=/some/dir)
#   SUMMARY.md              start here
#   domains.txt             hostnames Muse resolved - the "who is it phoning" answer
#   eslogger-muse.ndjson    every file/exec/XPC/mount/login-item event inside Muse.app
#   eslogger-exec.ndjson    every process created machine-wide (catches helpers spawned
#                           outside the bundle: osascript, shells, /tmp binaries)
#   dns.log                 raw tcpdump of port 53
#   nettop.csv              bytes in/out per connection, 2s samples
#   tcc-btm.ndjson          privacy-permission and background-item events
#   network.log             TCP/UDP endpoints (deduped, timestamped)
#   files.log               non-system paths it opened (deduped, timestamped)
#   processes.log           process tree, incl. helpers reparented to launchd
#   resources.log           CPU/RSS samples
#   unified.ndjson          its own unified log lines
#   app-stdout.log          its stdout/stderr
#   identity.txt launchd-*.txt launchagents-*.txt on-disk-*.txt harness.log
set -uo pipefail

APP="/Applications/Muse.app"
BUNDLE_ID="com.meta.endo"

SECS=300
TERMINATE=0
for a in "$@"; do
  case "$a" in
    --terminate) TERMINATE=1 ;;
    ''|*[!0-9]*) ;;
    *) SECS="$a" ;;
  esac
done

# ---------------------------------------------------------------- self-elevate
if [ "$(/usr/bin/id -u)" -ne 0 ]; then
  echo "Muse recording needs root for EndpointSecurity + tcpdump. Elevating once."
  exec /usr/bin/sudo -E "$0" "$@"
fi

# ---------------------------------------------------------------- who/where
TARGET_USER="${SUDO_USER:-}"
[ -z "$TARGET_USER" ] || [ "$TARGET_USER" = "root" ] && TARGET_USER="$(/usr/bin/stat -f %Su /dev/console)"
TARGET_UID="$(/usr/bin/id -u "$TARGET_USER")"
TARGET_HOME="$(/usr/bin/dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory 2>/dev/null | /usr/bin/awk '{print $2}')"
[ -n "${TARGET_HOME:-}" ] || TARGET_HOME="/Users/$TARGET_USER"
BASE="${MUSE_LOG_DIR:-$TARGET_HOME/.logs/muse}"
case "$BASE" in "~"*) BASE="$TARGET_HOME${BASE#\~}" ;; esac
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="$BASE/$STAMP"

/usr/bin/mkdir -p "$OUT" || { echo "cannot create $OUT" >&2; exit 1; }
/usr/bin/ln -sfn "$OUT" "$BASE/latest"
/usr/bin/chown "$TARGET_USER" "$BASE" 2>/dev/null
/usr/bin/chown -R "$TARGET_USER" "$OUT" 2>/dev/null

log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*" | /usr/bin/tee -a "$OUT/harness.log"; }
muse_pids() { /bin/ps -axo pid=,command= | /usr/bin/awk '/\/Applications\/Muse\.app\/Contents\/MacOS\//{print $1}'; }

log "user=$TARGET_USER home=$TARGET_HOME out=$OUT duration=${SECS}s"

# each run owns its own directory; earlier runs are left untouched
: > "$OUT/app-stdout.log"
/usr/bin/chown "$TARGET_USER" "$OUT/app-stdout.log" 2>/dev/null
/usr/bin/printf '%s\tduration=%ss\tuser=%s\t%s\n' "$STAMP" "$SECS" "$TARGET_USER" "$OUT" >> "$BASE/runs.log"

# ---------------------------------------------------------------- preflight
{
  /usr/bin/codesign -dv --verbose=4 "$APP" 2>&1
  echo; /usr/sbin/spctl -a -vvv "$APP" 2>&1
  echo; /usr/bin/xattr -l "$APP" 2>&1
  echo; /usr/bin/plutil -p "$APP/Contents/Info.plist" 2>&1
} > "$OUT/identity.txt" 2>&1
/usr/bin/launchctl list 2>/dev/null | /usr/bin/grep -iE 'meta\.|endo|muse' > "$OUT/launchd-before.txt"
/usr/bin/ls -la "$TARGET_HOME/Library/LaunchAgents" "$TARGET_HOME/Library/LaunchDaemons" 2>/dev/null > "$OUT/launchagents-before.txt"
/usr/bin/find "$TARGET_HOME/Library/Application Support/com.meta.endo" "$TARGET_HOME/Library/Caches/com.meta.endo" \
              "$TARGET_HOME/Library/Containers/com.meta.endo" -maxdepth 3 2>/dev/null | /usr/bin/head -400 \
  > "$OUT/on-disk-before.txt"

# ---------------------------------------------------------------- helpers
MONS=()
start_mon() { local f="$1"; shift; "$@" >> "$OUT/$f" 2>&1 & MONS+=("$!"); }

# ---------------------------------------------------------------- user-level monitors
start_mon unified.ndjson /usr/bin/log stream --style ndjson --level debug --predicate \
  'processImagePath BEGINSWITH "/Applications/Muse.app/" OR process == "Muse" OR eventMessage CONTAINS "com.meta.endo"'

poll() {
  local ts pids plist tmp line p
  : > "$OUT/.seen_proc"; : > "$OUT/.seen_net"; : > "$OUT/.seen_file"
  while :; do
    ts="$(date '+%Y-%m-%d %H:%M:%S')"
    pids="$(muse_pids)"
    if [ -n "$pids" ]; then
      plist="$(echo $pids | /usr/bin/tr ' ' ',')"
      /bin/ps -o pid=,ppid=,pgid=,user=,etime=,command= -p "$plist" 2>/dev/null | /usr/bin/cut -c1-170 |
      while IFS= read -r line; do
        if ! /usr/bin/grep -Fxq "$line" "$OUT/.seen_proc"; then
          printf '%s\t%s\n' "$ts" "$line" >> "$OUT/processes.log"
          printf '%s\n' "$line" >> "$OUT/.seen_proc"
        fi
      done
      /bin/ps -o pid=,ppid=,%cpu=,%mem=,rss=,etime=,stat= -p "$plist" 2>/dev/null |
        /usr/bin/sed "s/^/$ts\t/" >> "$OUT/resources.log"
      tmp="$OUT/.lsof.tmp"; : > "$tmp"
      for p in $pids; do
        /usr/sbin/lsof -nP -p "$p" 2>/dev/null | /usr/bin/awk -v ts="$ts" -v q="$p" '
          NR > 1 {
            type=$5; name=""
            for (i=9; i<=NF; i++) name = name (i>9 ? " " : "") $i
            sub(/ \(.*$/, "", name)
            if (name == "" || name == "->") next
            print ts "\t" type "\t" q "\t" name
          }' >> "$tmp"
      done
      if [ -s "$tmp" ]; then
        /usr/bin/awk -F'\t' '$2=="IPv4"||$2=="IPv6"||$2=="TCP"||$2=="UDP"{print $1"\t"$3"\t"$4}' "$tmp" |
        /usr/bin/sort -u | while IFS= read -r line; do
          /usr/bin/grep -Fxq "$line" "$OUT/.seen_net" || { printf '%s\n' "$line" >> "$OUT/network.log"; printf '%s\n' "$line" >> "$OUT/.seen_net"; }
        done
        /usr/bin/awk -F'\t' '$2!="IPv4"&&$2!="IPv6"&&$2!="TCP"&&$2!="UDP"{print $1"\t"$3"\t"$4}' "$tmp" |
        /usr/bin/grep -vE '^[0-9: -]+\t[0-9]+\t(/Applications/Muse\.app|/System/|/usr/lib/|/Library/Apple/|/dev/|/private/var/db/|/private/preboot|/private/var/folders/[^/]+/T/)' |
        /usr/bin/sort -u | while IFS= read -r line; do
          /usr/bin/grep -Fxq "$line" "$OUT/.seen_file" || { printf '%s\n' "$line" >> "$OUT/files.log"; printf '%s\n' "$line" >> "$OUT/.seen_file"; }
        done
        rm -f "$tmp"
      fi
    fi
    /usr/bin/launchctl list 2>/dev/null | /usr/bin/grep -iE 'meta\.|endo|muse' >> "$OUT/.launchctl.samples"
    sleep 2
  done
}
poll & MONS+=("$!")

# ---------------------------------------------------------------- launch as the user
APP_STARTED=0
if [ -n "$(muse_pids)" ]; then
  log "Muse already running - attaching to the existing instance"
else
  log "launching Muse as $TARGET_USER"
  /usr/bin/launchctl asuser "$TARGET_UID" /usr/bin/sudo -u "$TARGET_USER" /bin/sh -c \
    "\"$APP/Contents/MacOS/Muse\" >> \"$OUT/app-stdout.log\" 2>&1 &" >/dev/null 2>&1
  APP_STARTED=1
  for _ in $(/usr/bin/seq 1 40); do [ -n "$(muse_pids)" ] && break; sleep 0.5; done
  if [ -z "$(muse_pids)" ]; then
    log "direct launch did not register - trying LaunchServices (open -a)"
    /usr/bin/launchctl asuser "$TARGET_UID" /usr/bin/sudo -u "$TARGET_USER" /usr/bin/open -a "$APP" >/dev/null 2>&1
    for _ in $(/usr/bin/seq 1 40); do [ -n "$(muse_pids)" ] && break; sleep 0.5; done
  fi
fi
sleep 2
PIDS="$(muse_pids | /usr/bin/tr '\n' ' ')"
if [ -z "${PIDS// /}" ]; then log "ERROR: Muse never appeared; writing report with polling data only"; fi
log "muse pids: $PIDS"

# ---------------------------------------------------------------- kernel-level tracers
NTOPK=()
for p in $PIDS; do NTOPK+=(-p "$p"); done

if [ "$(/usr/bin/id -u)" -eq 0 ]; then
  start_mon eslogger-muse.ndjson /usr/bin/eslogger --select /Applications/Muse.app \
    exec fork exit open close create write rename unlink truncate copyfile clone chdir \
    mount unmount readdir searchfs setattrlist setextattr getextattr link dup access \
    uipc_connect xpc_connect bootstrap_look_up get_task remote_thread_create proc_suspend_resume \
    screensharing_attach btm_launch_item_add btm_launch_item_remove cs_invalidated kextload \
    setuid seteuid setgid setreuid signal su sudo profile_add tcc_modify \
    gatekeeper_user_override authorization_judgement
  start_mon eslogger-exec.ndjson /usr/bin/eslogger exec fork exit
  start_mon dns.log /usr/sbin/tcpdump -n -l -i any -s 0 'udp port 53 or tcp port 53'
  [ "${#NTOPK[@]}" -gt 0 ] && start_mon nettop.csv /usr/bin/nettop -L 0 -s 2 -n -x "${NTOPK[@]}"
  start_mon tcc-btm.ndjson /usr/bin/log stream --style ndjson --predicate \
    'subsystem == "com.apple.TCC" OR subsystem == "com.apple.backgroundtaskmanagement"'
  log "root tracers started (eslogger, tcpdump/DNS, nettop, TCC+BTM)"
else
  log "WARNING: not root - kernel-level tracers skipped (run via sudo for full coverage)"
fi

# ---------------------------------------------------------------- run
log "recording for ${SECS}s - Ctrl-C to stop early"

finish() {
  for p in "${MONS[@]}"; do kill "$p" 2>/dev/null; done
  sleep 1
  for p in "${MONS[@]}"; do kill -9 "$p" 2>/dev/null; done
  if [ "$TERMINATE" -eq 1 ] && [ "$APP_STARTED" -eq 1 ]; then
    log "quitting Muse"
    /usr/bin/launchctl asuser "$TARGET_UID" /usr/bin/sudo -u "$TARGET_USER" /usr/bin/osascript \
      -e 'tell application "Muse" to quit' >/dev/null 2>&1 || { for p in $PIDS; do kill "$p" 2>/dev/null; done; }
  fi

  /usr/bin/launchctl list 2>/dev/null | /usr/bin/grep -iE 'meta\.|endo|muse' > "$OUT/launchd-after.txt"
  /usr/bin/ls -la "$TARGET_HOME/Library/LaunchAgents" "$TARGET_HOME/Library/LaunchDaemons" 2>/dev/null > "$OUT/launchagents-after.txt"
  /usr/bin/find "$TARGET_HOME/Library/Application Support/com.meta.endo" "$TARGET_HOME/Library/Caches/com.meta.endo" \
                "$TARGET_HOME/Library/Containers/com.meta.endo" -maxdepth 3 2>/dev/null | /usr/bin/head -400 \
    > "$OUT/on-disk-after.txt"

  # hostnames it resolved
  /usr/bin/grep -oE '(A|AAAA|HTTPS|CNAME|PTR)\? [^ ]+' "$OUT/dns.log" 2>/dev/null |
    /usr/bin/awk '{print $2}' | /usr/bin/sed 's/\.$//' | /usr/bin/sort | /usr/bin/uniq -c |
    /usr/bin/sort -rn > "$OUT/domains.txt"
  # reverse DNS for bare IPs seen in sockets
  /usr/bin/awk -F'\t' '{n=$3; sub(/^.*->/,"",n); sub(/:[0-9]+$/,"",n); if (n ~ /^[0-9a-fA-F:.]+$/) print n}' \
    "$OUT/network.log" 2>/dev/null | /usr/bin/sort -u | /usr/bin/head -60 |
    while read -r ip; do
      printf '%s  %s\n' "$ip" "$(/usr/bin/dig +short +time=1 +tries=1 -x "$ip" 2>/dev/null | /usr/bin/sed 's/\.$//' | /usr/bin/head -1)"
    done > "$OUT/hosts.txt"

  {
    echo "# Muse activity report - $(date '+%Y-%m-%d %H:%M:%S')"
    echo
    echo "- App: \`$APP\` (com.meta.endo), launched as \`$TARGET_USER\`"
    echo "- Recorded ${SECS}s; sampling 2s; EndpointSecurity + DNS + nettop + TCC tracing on"
    echo "- Run directory: \`$OUT\`"
    echo "- All runs kept in \`$BASE\` (index \`runs.log\`, newest linked as \`latest\`)"
    echo
    echo "## Counts"
    printf -- "- process/helper records: %s\n" "$(/usr/bin/wc -l < "$OUT/processes.log" | /usr/bin/tr -d ' ')"
    printf -- "- EndpointSecurity events: %s\n" "$(/usr/bin/wc -l < "$OUT/eslogger-muse.ndjson" | /usr/bin/tr -d ' ')"
    printf -- "- processes spawned machine-wide: %s\n" "$(/usr/bin/wc -l < "$OUT/eslogger-exec.ndjson" | /usr/bin/tr -d ' ')"
    printf -- "- DNS queries captured: %s\n" "$(/usr/bin/wc -l < "$OUT/dns.log" | /usr/bin/tr -d ' ')"
    printf -- "- distinct network endpoints: %s\n" "$(/usr/bin/wc -l < "$OUT/network.log" | /usr/bin/tr -d ' ')"
    printf -- "- distinct non-system files: %s\n" "$(/usr/bin/wc -l < "$OUT/files.log" | /usr/bin/tr -d ' ')"
    printf -- "- unified log lines: %s\n" "$(/usr/bin/wc -l < "$OUT/unified.ndjson" | /usr/bin/tr -d ' ')"
    echo
    echo "## Processes and helpers"
    echo '```'
    /usr/bin/cut -f2- "$OUT/processes.log" | /usr/bin/awk '{print substr($0,1,170)}' | /usr/bin/head -40
    echo '```'
    echo
    echo "## Domain names resolved (count  name)"
    echo '```'
    /usr/bin/head -60 "$OUT/domains.txt"
    echo '```'
    echo
    echo "## Outbound endpoints (pid  socket)"
    echo '```'
    /usr/bin/awk -F'\t' '{print $2"  "$3}' "$OUT/network.log" | /usr/bin/sort -u | /usr/bin/head -60
    echo '```'
    echo
    echo "## Reverse DNS"
    echo '```'
    /usr/bin/head -40 "$OUT/hosts.txt"
    echo '```'
    echo
    echo "## Non-system paths opened (most frequent first)"
    echo '```'
    /usr/bin/awk -F'\t' '{print $3}' "$OUT/files.log" | /usr/bin/sort | /usr/bin/uniq -c |
      /usr/bin/sort -rn | /usr/bin/head -60
    echo '```'
    echo
    echo "## Login items / launchd (including anything it registered while running)"
    echo '```'
    /usr/bin/grep -h 'btm_launch_item_add' "$OUT/eslogger-muse.ndjson" 2>/dev/null | /usr/bin/head -5
    /usr/bin/diff "$OUT/launchd-before.txt" "$OUT/launchd-after.txt" 2>/dev/null | /usr/bin/head -20
    /usr/bin/diff "$OUT/launchagents-before.txt" "$OUT/launchagents-after.txt" 2>/dev/null | /usr/bin/head -20
    echo '```'
    echo
    echo "## Permission (TCC) events for Muse"
    echo '```'
    /usr/bin/grep -i 'muse\|com\.meta\.endo' "$OUT/tcc-btm.ndjson" 2>/dev/null |
      /usr/bin/head -20 | /usr/bin/cut -c1-220
    echo '```'
    echo
    echo "## Deeper digging"
    echo '```sh'
    echo "# every exec + argv from the app:"
    echo "jq -r 'select(.event.exec!=null) | \"\\(.time) \\(.process.executable.path) \\(.event.exec.args|join(\" \"))\"' $OUT/eslogger-muse.ndjson | head -50"
    echo "# everything it wrote under your home:"
    echo "jq -r 'select(.event.write!=null) | .event.write.target.path' $OUT/eslogger-muse.ndjson | sort | uniq -c | sort -rn | head -40"
    echo "# per-connection byte volumes:"
    echo "column -s, -t < $OUT/nettop.csv | head -30"
    echo '```'
  } > "$OUT/SUMMARY.md" 2>&1

  /usr/bin/chown -R "$TARGET_USER" "$OUT" "$BASE/runs.log" 2>/dev/null
  rm -f "$OUT/.seen_proc" "$OUT/.seen_net" "$OUT/.seen_file" "$OUT/.launchctl.samples" "$OUT/.lsof.tmp"
  log "done - report: $OUT/SUMMARY.md"
  echo
  /usr/bin/head -30 "$OUT/SUMMARY.md"
}
trap 'log "interrupted"; finish; exit 0' INT TERM

sleep "$SECS"
finish
