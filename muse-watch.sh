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
# fixed PATH: bare names resolve to system binaries only, so nothing user-writable wins
PATH="/usr/bin:/bin:/usr/sbin:/sbin"; export PATH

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
if [ "$(id -u)" -ne 0 ]; then
  echo "Muse recording needs root for EndpointSecurity + tcpdump. Elevating once."
  exec sudo -E "$0" "$@"
fi

# ---------------------------------------------------------------- who/where
TARGET_USER="${SUDO_USER:-}"
[ -z "$TARGET_USER" ] || [ "$TARGET_USER" = "root" ] && TARGET_USER="$(stat -f %Su /dev/console)"
TARGET_UID="$(id -u "$TARGET_USER")"
TARGET_HOME="$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
[ -n "${TARGET_HOME:-}" ] || TARGET_HOME="/Users/$TARGET_USER"
BASE="${MUSE_LOG_DIR:-$TARGET_HOME/.logs/muse}"
case "$BASE" in "~"*) BASE="$TARGET_HOME${BASE#\~}" ;; esac
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="$BASE/$STAMP"

mkdir -p "$OUT" || { echo "cannot create $OUT" >&2; exit 1; }
ln -sfn "$OUT" "$BASE/latest"
chown "$TARGET_USER" "$BASE" 2>/dev/null
chown -R "$TARGET_USER" "$OUT" 2>/dev/null

# NOTE: the helper must not be called `log` - a shell function shadows /usr/bin/log,
# which silently broke every `log stream` invocation until this was renamed.
note() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$OUT/harness.log"; }
muse_pids() { ps -axo pid=,command= | awk '/\/Applications\/Muse\.app\/Contents\/MacOS\//{print $1}'; }

note "user=$TARGET_USER home=$TARGET_HOME out=$OUT duration=${SECS}s"

# each run owns its own directory; earlier runs are left untouched
: > "$OUT/app-stdout.log"
chown "$TARGET_USER" "$OUT/app-stdout.log" 2>/dev/null
printf '%s\tduration=%ss\tuser=%s\t%s\n' "$STAMP" "$SECS" "$TARGET_USER" "$OUT" >> "$BASE/runs.log"

# ---------------------------------------------------------------- preflight
{
  codesign -dv --verbose=4 "$APP" 2>&1
  echo; spctl -a -vvv "$APP" 2>&1
  echo; xattr -l "$APP" 2>&1
  echo; plutil -p "$APP/Contents/Info.plist" 2>&1
} > "$OUT/identity.txt" 2>&1
launchctl list 2>/dev/null | grep -iE 'meta\.|endo|muse' > "$OUT/launchd-before.txt"
ls -la "$TARGET_HOME/Library/LaunchAgents" "$TARGET_HOME/Library/LaunchDaemons" 2>/dev/null > "$OUT/launchagents-before.txt"
find "$TARGET_HOME/Library/Application Support/com.meta.endo" "$TARGET_HOME/Library/Caches/com.meta.endo" \
              "$TARGET_HOME/Library/Containers/com.meta.endo" -maxdepth 3 2>/dev/null | head -400 \
  > "$OUT/on-disk-before.txt"

# ---------------------------------------------------------------- helpers
MONS=()
start_mon() { local f="$1"; shift; "$@" >> "$OUT/$f" 2>&1 & MONS+=("$!"); }

# ---------------------------------------------------------------- user-level monitors
MUSE_PRED='processImagePath BEGINSWITH "/Applications/Muse.app/" OR process == "Muse" OR eventMessage CONTAINS "com.meta.endo"'
TCC_PRED='subsystem == "com.apple.TCC" OR subsystem == "com.apple.backgroundtaskmanagement"'
T0="$(date '+%Y-%m-%d %H:%M:%S')"
start_mon unified.stream.ndjson log stream --style ndjson --level debug --predicate "$MUSE_PRED"

poll() {
  local ts pids plist tmp line p
  : > "$OUT/.seen_proc"; : > "$OUT/.seen_net"; : > "$OUT/.seen_file"
  while :; do
    ts="$(date '+%Y-%m-%d %H:%M:%S')"
    pids="$(muse_pids)"
    if [ -n "$pids" ]; then
      plist="$(echo $pids | tr ' ' ',')"
      ps -o pid=,ppid=,pgid=,user=,lstart=,command= -p "$plist" 2>/dev/null | cut -c1-200 |
      while IFS= read -r line; do
        if ! grep -Fxq "$line" "$OUT/.seen_proc"; then
          printf '%s\t%s\n' "$ts" "$line" >> "$OUT/processes.log"
          printf '%s\n' "$line" >> "$OUT/.seen_proc"
        fi
      done
      ps -o pid=,ppid=,%cpu=,%mem=,rss=,etime=,stat= -p "$plist" 2>/dev/null |
        sed "s/^/$ts\t/" >> "$OUT/resources.log"
      tmp="$OUT/.lsof.tmp"; : > "$tmp"
      for p in $pids; do
        lsof -nP -p "$p" 2>/dev/null | awk -v ts="$ts" -v q="$p" '
          NR > 1 {
            type=$5; name=""
            for (i=9; i<=NF; i++) name = name (i>9 ? " " : "") $i
            sub(/ \(.*$/, "", name)
            if (name == "" || name == "->") next
            print ts "\t" type "\t" q "\t" name
          }' >> "$tmp"
      done
      if [ -s "$tmp" ]; then
        awk -F'\t' '$2=="IPv4"||$2=="IPv6"||$2=="TCP"||$2=="UDP"{print $1"\t"$3"\t"$4}' "$tmp" |
        sort -u | while IFS= read -r line; do
          grep -Fxq "$line" "$OUT/.seen_net" || { printf '%s\n' "$line" >> "$OUT/network.log"; printf '%s\n' "$line" >> "$OUT/.seen_net"; }
        done
        awk -F'\t' '$2!="IPv4"&&$2!="IPv6"&&$2!="TCP"&&$2!="UDP"{print $1"\t"$3"\t"$4}' "$tmp" |
        grep -vE '^[0-9: -]+\t[0-9]+\t(/Applications/Muse\.app|/System/|/usr/lib/|/Library/Apple/|/dev/|/private/var/db/|/private/preboot|/private/var/folders/[^/]+/T/)' |
        sort -u | while IFS= read -r line; do
          grep -Fxq "$line" "$OUT/.seen_file" || { printf '%s\n' "$line" >> "$OUT/files.log"; printf '%s\n' "$line" >> "$OUT/.seen_file"; }
        done
        rm -f "$tmp"
      fi
    fi
    launchctl list 2>/dev/null | grep -iE 'meta\.|endo|muse' >> "$OUT/.launchctl.samples"
    sleep 2
  done
}
poll & MONS+=("$!")

# ---------------------------------------------------------------- launch as the user
APP_STARTED=0
if [ -n "$(muse_pids)" ]; then
  note "Muse already running - attaching to the existing instance"
else
  note "launching Muse as $TARGET_USER"
  launchctl asuser "$TARGET_UID" sudo -u "$TARGET_USER" sh -c \
    "\"$APP/Contents/MacOS/Muse\" >> \"$OUT/app-stdout.log\" 2>&1 &" >/dev/null 2>&1
  APP_STARTED=1
  for _ in $(seq 1 40); do [ -n "$(muse_pids)" ] && break; sleep 0.5; done
  if [ -z "$(muse_pids)" ]; then
    note "direct launch did not register - trying LaunchServices (open -a)"
    launchctl asuser "$TARGET_UID" sudo -u "$TARGET_USER" open -a "$APP" >/dev/null 2>&1
    for _ in $(seq 1 40); do [ -n "$(muse_pids)" ] && break; sleep 0.5; done
  fi
fi
sleep 2
PIDS="$(muse_pids | tr '\n' ' ')"
if [ -z "${PIDS// /}" ]; then note "ERROR: Muse never appeared; writing report with polling data only"; fi
note "muse pids: $PIDS"

# ---------------------------------------------------------------- kernel-level tracers
NTOPK=()
for p in $PIDS; do NTOPK+=(-p "$p"); done

if [ "$(id -u)" -eq 0 ]; then
  start_mon eslogger-muse.ndjson eslogger --select /Applications/Muse.app \
    exec fork exit open close create write rename unlink truncate copyfile clone chdir \
    mount unmount readdir searchfs setattrlist setextattr getextattr link dup access \
    uipc_connect xpc_connect bootstrap_look_up get_task remote_thread_create proc_suspend_resume \
    screensharing_attach btm_launch_item_add btm_launch_item_remove cs_invalidated kextload \
    setuid seteuid setgid setreuid signal su sudo profile_add tcc_modify \
    gatekeeper_user_override authorization_judgement
  start_mon eslogger-exec.ndjson eslogger exec fork exit
  start_mon dns.log tcpdump -n -l -i any -s 0 'udp port 53 or tcp port 53'
  [ "${#NTOPK[@]}" -gt 0 ] && start_mon nettop.csv nettop -L 0 -s 2 -n -x "${NTOPK[@]}"
  start_mon tcc-btm.ndjson log stream --style ndjson --predicate "$TCC_PRED"
  note "root tracers started (eslogger, tcpdump/DNS, nettop, TCC+BTM)"
else
  note "WARNING: not root - kernel-level tracers skipped (run via sudo for full coverage)"
fi

# ---------------------------------------------------------------- run
note "recording for ${SECS}s - Ctrl-C to stop early"

finish() {
  for p in "${MONS[@]}"; do kill "$p" 2>/dev/null; done
  sleep 1
  for p in "${MONS[@]}"; do kill -9 "$p" 2>/dev/null; done
  if [ "$TERMINATE" -eq 1 ] && [ "$APP_STARTED" -eq 1 ]; then
    note "quitting Muse"
    launchctl asuser "$TARGET_UID" sudo -u "$TARGET_USER" osascript \
      -e 'tell application "Muse" to quit' >/dev/null 2>&1 || { for p in $PIDS; do kill "$p" 2>/dev/null; done; }
  fi

  launchctl list 2>/dev/null | grep -iE 'meta\.|endo|muse' > "$OUT/launchd-after.txt"
  ls -la "$TARGET_HOME/Library/LaunchAgents" "$TARGET_HOME/Library/LaunchDaemons" 2>/dev/null > "$OUT/launchagents-after.txt"
  find "$TARGET_HOME/Library/Application Support/com.meta.endo" "$TARGET_HOME/Library/Caches/com.meta.endo" \
                "$TARGET_HOME/Library/Containers/com.meta.endo" -maxdepth 3 2>/dev/null | head -400 \
    > "$OUT/on-disk-after.txt"

  # One-shot read of the persisted log store over the recording window. The live stream
  # above can lose its block-buffered tail when killed; this cannot.
  log show --style ndjson --info --debug --start "$T0" --end "$(date '+%Y-%m-%d %H:%M:%S')" \
    --predicate "$MUSE_PRED" > "$OUT/unified.ndjson" 2> "$OUT/.logshow.err"
  [ -s "$OUT/unified.ndjson" ] || cp "$OUT/unified.stream.ndjson" "$OUT/unified.ndjson" 2>/dev/null

  # hostnames it resolved
  grep -oE '(A|AAAA|HTTPS|CNAME|PTR)\? [^ ]+' "$OUT/dns.log" 2>/dev/null |
    awk '{print $2}' | sed 's/\.$//' | sort | uniq -c |
    sort -rn > "$OUT/domains.txt"
  # reverse DNS for bare IPs seen in sockets
  awk -F'\t' '{n=$3; sub(/^.*->/,"",n); sub(/:[0-9]+$/,"",n); if (n ~ /^[0-9a-fA-F:.]+$/) print n}' \
    "$OUT/network.log" 2>/dev/null | sort -u | head -60 |
    while read -r ip; do
      printf '%s  %s\n' "$ip" "$(dig +short +time=1 +tries=1 -x "$ip" 2>/dev/null | sed 's/\.$//' | head -1)"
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
    printf -- "- process/helper records: %s\n" "$(wc -l < "$OUT/processes.log" | tr -d ' ')"
    printf -- "- EndpointSecurity events: %s\n" "$(wc -l < "$OUT/eslogger-muse.ndjson" | tr -d ' ')"
    printf -- "- processes spawned machine-wide: %s\n" "$(wc -l < "$OUT/eslogger-exec.ndjson" | tr -d ' ')"
    printf -- "- DNS queries captured: %s\n" "$(wc -l < "$OUT/dns.log" | tr -d ' ')"
    printf -- "- distinct network endpoints: %s\n" "$(wc -l < "$OUT/network.log" | tr -d ' ')"
    printf -- "- distinct non-system files: %s\n" "$(wc -l < "$OUT/files.log" | tr -d ' ')"
    printf -- "- unified log lines: %s\n" "$(wc -l < "$OUT/unified.ndjson" | tr -d ' ')"
    echo
    echo "## Processes and helpers"
    echo '```'
    cut -f2- "$OUT/processes.log" | awk '{print substr($0,1,170)}' | head -40
    echo '```'
    echo
    echo "## Domain names resolved (count  name)"
    echo '```'
    head -60 "$OUT/domains.txt"
    echo '```'
    echo
    echo "## Outbound endpoints (pid  socket)"
    echo '```'
    awk -F'\t' '{print $2"  "$3}' "$OUT/network.log" | sort -u | head -60
    echo '```'
    echo
    echo "## Reverse DNS"
    echo '```'
    head -40 "$OUT/hosts.txt"
    echo '```'
    echo
    echo "## Non-system paths opened (most frequent first)"
    echo '```'
    awk -F'\t' '{print $3}' "$OUT/files.log" | sort | uniq -c |
      sort -rn | head -60
    echo '```'
    echo
    echo "## Login items / launchd (including anything it registered while running)"
    echo '```'
    grep -h 'btm_launch_item_add' "$OUT/eslogger-muse.ndjson" 2>/dev/null | head -5
    diff "$OUT/launchd-before.txt" "$OUT/launchd-after.txt" 2>/dev/null | head -20
    diff "$OUT/launchagents-before.txt" "$OUT/launchagents-after.txt" 2>/dev/null | head -20
    echo '```'
    echo
    echo "## Permission (TCC) events for Muse"
    echo '```'
    grep -i 'muse\|com\.meta\.endo' "$OUT/tcc-btm.ndjson" 2>/dev/null |
      head -20 | cut -c1-220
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

  chown -R "$TARGET_USER" "$OUT" "$BASE/runs.log" 2>/dev/null
  rm -f "$OUT/.seen_proc" "$OUT/.seen_net" "$OUT/.seen_file" "$OUT/.launchctl.samples" "$OUT/.lsof.tmp"
  note "done - report: $OUT/SUMMARY.md"
  echo
  head -30 "$OUT/SUMMARY.md"
}
trap 'note "interrupted"; finish; exit 0' INT TERM HUP

sleep "$SECS"
finish
