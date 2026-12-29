#!/bin/sh
set -e

# If any MOTD file exists in /motds, initialize docker.motd with it
FIRST_MOTD=$(find /motds -name "*.txt" 2>/dev/null | sort | head -n 1)
if [ -n "$FIRST_MOTD" ] && [ -f "$FIRST_MOTD" ]; then
    cp "$FIRST_MOTD" /conf/docker.motd 2>/dev/null || true
    mkdir -p /inspircd/conf 2>/dev/null || true
    cp "$FIRST_MOTD" /inspircd/conf/docker.motd 2>/dev/null || true
fi

echo "[*] Launching IRC MOTD Rotator Proxy on port 6667..."
python3 /motd_rotator.py &
ROTATOR_PID=$!

cleanup() {
    echo "[*] Shutting down container processes..."
    kill -TERM "$ROTATOR_PID" 2>/dev/null || true
    kill -TERM "$INSP_PID" 2>/dev/null || true
    wait "$ROTATOR_PID" 2>/dev/null || true
    wait "$INSP_PID" 2>/dev/null || true
    exit 0
}

trap cleanup TERM INT

# Launch original InspIRCd entrypoint in background
echo "[*] Launching InspIRCd core on internal port 6668..."
/entrypoint.sh "$@" &
INSP_PID=$!

# Wait for InspIRCd process
wait "$INSP_PID"
cleanup
