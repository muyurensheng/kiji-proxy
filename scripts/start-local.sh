#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
binary="$PWD/kiji-proxy"
pidfile=data/proxy.pid
log="$PWD/logs/proxy.log"

# A stale PID must never let stop signal an unrelated process.
running() {
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] &&
        [[ $(ps -ww -p "$pid" -o command= 2>/dev/null) == "$binary -config config.json" ]]
}

diagnostics() {
    while IFS= read -r line; do
        case "$line" in
            *"[TransparentProxy] Received request:"*) continue ;;
            *"Starting transparent proxy on "*)
                printf '%s\n' "$line"
                touch data/launcher.lock/ready 2>/dev/null || true ;;
            *[Ww]arn*|*[Ee]rror:*|*[Ff]ail*|*[Ff]atal*|*panic:*|*⚠*|*❌*|*"[WebSocket] Protected connection"*|*"[WebSocket] Closing protected"*)
                printf '%s\n' "$line" ;;
        esac
    done
}

if [[ ${1:-} == --run ]]; then
    echo "$$" > "$pidfile"
    exec env -i HOME="$PWD/data" KIJI_DATA_PATH="$PWD/data" PATH="$PATH" \
        "$binary" -config config.json </dev/null > >(diagnostics >>"$log" 2>&1) 2>&1
fi

label="local.kiji.proxy.$(printf '%s' "$PWD" | cksum | cut -d' ' -f1)"
mkdir -p data logs
mkdir data/launcher.lock 2>/dev/null || { echo "Another launcher is active." >&2; exit 1; }
trap 'rm -f data/launcher.lock/ready; rmdir data/launcher.lock' EXIT
pid=""
if [[ -f "$pidfile" ]]; then read -r pid < "$pidfile" || pid=""; fi

case "${1:-start}" in
    status)
        if running; then echo "Running (PID $pid). Log: $log"; exit 0; fi
        echo "Stopped"; exit 1 ;;
    stop)
        if [[ "$OSTYPE" == darwin* ]] && launchctl list "$label" >/dev/null 2>&1; then
            launchctl remove "$label"
        elif running; then
            kill -TERM "$pid"
        else
            echo "Already stopped"
            exit 0
        fi
        for ((i=0; i<100; i++)); do
            if ! running; then rm -f "$pidfile"; echo "Stopped"; exit 0; fi
            sleep 0.1
        done
        echo "Shutdown still pending (PID $pid)." >&2
        exit 1 ;;
    start)
        if running; then echo "Already running (PID $pid). Log: $log"; exit 0; fi ;;
    *) echo "Usage: $0 [start|status|stop]" >&2; exit 2 ;;
esac

[[ -s certs/ca.key && -s certs/ca.crt ]] || { echo "Missing CA files" >&2; exit 1; }
[[ -x "$binary" && -s config.json ]] || { echo "Missing binary or config.json" >&2; exit 1; }
touch "$log"
chmod 600 "$log"

rm -f "$pidfile"
pid=""
if [[ "$OSTYPE" == darwin* ]]; then
    launchctl submit -l "$label" -- /bin/bash "$PWD/start" --run
else
    nohup /bin/bash "$PWD/start" --run </dev/null >/dev/null 2>&1 &
fi
for ((i=0; i<300; i++)); do
    if [[ -s "$pidfile" ]]; then read -r pid < "$pidfile"; fi
    if [[ -e data/launcher.lock/ready ]] && running; then
        echo "Started (PID $pid). Log: $log"
        exit 0
    fi
    if [[ -n "$pid" ]] && ! kill -0 "$pid" 2>/dev/null; then
        # Prevent launchd from retrying a broken configuration indefinitely.
        if [[ "$OSTYPE" == darwin* ]]; then launchctl remove "$label" 2>/dev/null || true; fi
        rm -f "$pidfile"
        echo "Startup failed. Check $log" >&2
        exit 1
    fi
    sleep 0.1
done
echo "Startup not confirmed (PID $pid). Check $log" >&2
exit 1
