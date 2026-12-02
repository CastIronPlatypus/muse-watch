# muse-watch

Record what Meta **Muse** (`/Applications/Muse.app`, bundle `com.meta.endo`) actually does:
every file it opens or writes, every process it spawns, every XPC/launchd/login-item
registration, every DNS lookup and network endpoint, plus its privacy-permission decisions.

Built after noticing the app ships with broad entitlements — calendar, contacts, camera,
microphone, photos, Reminders, Desktop/Documents/Downloads, AppleScript automation, location,
speech recognition — alongside an analytics token and a Sparkle update feed. This harness
answers "what is it doing?" with kernel-level evidence rather than guesses.

Read-only observation: nothing is patched, injected or blocked. The app runs normally.

## Requirements

- macOS 14+ (uses EndpointSecurity via `/usr/bin/eslogger`, present since Ventura)
- `sudo` — `eslogger`, `tcpdump` and per-process `nettop` need root
- Full Disk Access for your terminal (System Settings → Privacy & Security → Full Disk Access),
  otherwise `eslogger-muse.ndjson` comes back empty

## Usage

```bash
./muse-watch.sh            # record 5 minutes
./muse-watch.sh 900        # record 15 minutes
./muse-watch.sh 300 --terminate   # also quit Muse when done
```

The script self-elevates once. It launches Muse as *you* (via `launchctl asuser`), not as
root, so permission prompts and app behaviour stay realistic while tracing runs privileged.

Logs land in `~/.logs/muse/<timestamp>/` — one directory per run, nothing is ever overwritten.
`~/.logs/muse/latest` symlinks the newest run and `~/.logs/muse/runs.log` indexes them all.
Override the root with `MUSE_LOG_DIR=/some/dir`.

Quit Muse before starting a run for a clean cold-start baseline; if it is already running the
harness attaches to the existing instance instead of relaunching it.

## What gets recorded

| File | Contents |
|---|---|
| `SUMMARY.md` | Digest: helpers, resolved hostnames, endpoints, top paths, permission events |
| `domains.txt` | Every hostname resolved during the run |
| `eslogger-muse.ndjson` | EndpointSecurity events for the whole `Muse.app` tree: `exec`, `fork`, `open`, `create`, `write`, `rename`, `unlink`, `mount`, `xpc_connect`, `btm_launch_item_add`, `cs_invalidated`, `tcc_modify`, `su`, `kextload`, remote thread creation, screen sharing |
| `eslogger-exec.ndjson` | Every process created machine-wide, so helpers spawned *outside* the bundle (osascript, shells, `/tmp` binaries) still show up |
| `dns.log` | Raw `tcpdump` capture of port 53 |
| `nettop.csv` | Per-connection byte counters, 2s samples |
| `tcc-btm.ndjson` | TCC (privacy permission) and background-task-management events |
| `network.log`, `files.log` | Socket endpoints and non-system paths, deduped with timestamps |
| `processes.log`, `resources.log` | Process tree (incl. helpers reparented to launchd), CPU/RSS |
| `unified.ndjson`, `app-stdout.log` | The app's own unified-log lines and stdout/stderr |
| `identity.txt`, `launchd-*.txt`, `launchagents-*.txt`, `on-disk-*.txt` | Signature/permissions and before/after state around the run |

Deeper digging (examples also printed at the end of `SUMMARY.md`):

```bash
jq -r 'select(.event.exec!=null) | "\(.time) \(.process.executable.path) \(.event.exec.args|join(" "))"' \
  ~/.logs/muse/latest/eslogger-muse.ndjson | head -50
jq -r 'select(.event.write!=null) | .event.write.target.path' \
  ~/.logs/muse/latest/eslogger-muse.ndjson | sort | uniq -c | sort -rn | head -40
column -s, -t < ~/.logs/muse/latest/nettop.csv | head -30
```

## Privacy

The output is sensitive: it contains your local file paths, the domains you resolve, remote
endpoints and (in `identity.txt`) the app's `Info.plist`. `runs/`, `~/.logs/` and any captured
output are gitignored — do not publish a run directory.

`muse-watch-root.sh` is the standalone root-only tracer used during development; `muse-watch.sh`
now does everything it does and more, so it is kept only for reference.
