#!/bin/bash
# muse-watch-root.sh - kernel-level tracer for Meta Muse. Must run with admin rights.
#
# Attaches to already-running Muse processes (start muse-watch.sh first) and records:
#   eslogger-muse.ndjson         EndpointSecurity syscalls for everything in Muse.app:
#                                exec/fork/exit, open/create/write/rename/unlink, mount,
#                                setattrlist, xpc_connect, btm_launch_item_add (login items),
#                                cs_invalidated, kextload, tcc_modify, setuid ...
#   eslogger-system-exec.json    every exec/fork on the box, so helpers Muse spawns from
#                                OUTSIDE its bundle (osascript, shell, /tmp binaries) still show
#   dns.log                      all DNS queries (tcpdump, port 53) -> the domains it resolves
#   nettop.csv                   per-connection byte counters for Muse pids (2s samples)
#   tcc-btm.ndjson               TCC (privacy permission) and background-task-management events
#
# Usage:  sudo ./muse-watch-root.sh <run-dir> [seconds]
#   run-dir   the directory muse-watch.sh created (it prints the path)
#   seconds   default 120
set -uo pipefail

RUN="${1:-}"
SECS="${2:-120}"
case "$SECS" in ''|*[!0-9]*) SECS=120 ;; esac
if [ "$(/usr/bin/id -u)" -ne 0 ]; then echo "this needs admin rights: sudo $0 $RUN $SECS" >&2; exit 1; fi
if [ -z "$RUN" ] || [ ! -d "$RUN" ]; then echo "usage: $0 <run-dir> [seconds]" >&2; exit 2; fi

PIDS="$(/bin/ps -axo pid=,command= | /usr/bin/awk '/\/Applications\/Muse\.app\/Contents\/MacOS\//{print $1}')"
if [ -z "$PIDS" ]; then echo "Muse is not running - start muse-watch.sh first" >&2; exit 3; fi
NTOPK=()
for p in $PIDS; do NTOPK+=(-p "$p"); done
echo "tracing pids: $(echo $PIDS | /usr/bin/tr '\n' ' ')"
echo "writing to:  $RUN"

JOBS=()
spawn() { local f="$1"; shift; "$@" >> "$RUN/$f" 2>&1 & JOBS+=("$!"); }

# EndpointSecurity: everything the app bundle does, and every process creation machine-wide.
spawn eslogger-muse.ndjson /usr/bin/eslogger --select /Applications/Muse.app \
  exec fork exit execve open close create write rename unlink truncate copyfile clone chdir \
  mount unmount readdir searchfs setattrlist setextattr getextattr link dup \
  uipc_connect xpc_connect btm_launch_item_add btm_launch_item_remove cs_invalidated kextload \
  setuid seteuid setgid setreuid signal su sudo profile_add tcc_modify gatekeeper_user_override

spawn eslogger-system-exec.json /usr/bin/eslogger exec fork exit

# DNS queries reveal the hostnames behind the IPs.
spawn dns.log /usr/sbin/tcpdump -n -l -i any -s 0 'udp port 53 or tcp port 53'

# Per-connection byte counters for the app's pids (CSV, streaming).
spawn nettop.csv /usr/bin/nettop -L 0 -s 2 -n -x "${NTOPK[@]}"

# Privacy-permission decisions and login/background item registration.
spawn tcc-btm.ndjson /usr/bin/log stream --style ndjson --predicate \
  'subsystem == "com.apple.TCC" OR subsystem == "com.apple.backgroundtaskmanagement"'

sleep 2
echo "tracing for ${SECS}s ..."
sleep "$SECS"

for j in "${JOBS[@]}"; do kill "$j" 2>/dev/null; done
sleep 1
for j in "${JOBS[@]}"; do kill -9 "$j" 2>/dev/null; done
echo "root trace done:"
/usr/bin/wc -l "$RUN"/eslogger-muse.ndjson "$RUN"/eslogger-system-exec.json "$RUN"/dns.log "$RUN"/nettop.csv "$RUN"/tcc-btm.ndjson 2>/dev/null
