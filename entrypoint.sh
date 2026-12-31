#!/bin/sh
set -e

IRC_PORT="${IRC_PORT:-6697}"
TLS_ENABLED="${TLS_ENABLED:-true}"
AUTH_ENABLED="${AUTH_ENABLED:-true}"
SERVER_NAME="${SERVER_NAME:-irc.tor.local}"
CERT_CN="${CERT_CN:-$SERVER_NAME}"
TLS_CERT_FILE="${TLS_CERT_FILE:-/certs/server.crt}"
TLS_KEY_FILE="${TLS_KEY_FILE:-/certs/server.key}"
USER_DB_PATH="${USER_DB_PATH:-/data/users.db}"

export ROTATOR_LISTEN_PORT="$IRC_PORT"
export TLS_ENABLED AUTH_ENABLED SERVER_NAME TLS_CERT_FILE TLS_KEY_FILE USER_DB_PATH

is_true() {
    case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
        1|true|yes|on|tak|t) return 0 ;;
        *) return 1 ;;
    esac
}

echo "======================================================="
echo "  IRC-Tor-Kuby — start serwera"
echo "  Port:         $IRC_PORT"
echo "  Server name:  $SERVER_NAME"
echo "  TLS:          $TLS_ENABLED"
echo "  Auth (login): $AUTH_ENABLED"
echo "======================================================="

# Sync initial MOTD if present
FIRST_MOTD=$(find /motds -name "*.txt" 2>/dev/null | sort | head -n 1 || true)
if [ -n "$FIRST_MOTD" ] && [ -f "$FIRST_MOTD" ]; then
    cp "$FIRST_MOTD" /conf/docker.motd 2>/dev/null || true
    mkdir -p /inspircd/conf 2>/dev/null || true
    cp "$FIRST_MOTD" /inspircd/conf/docker.motd 2>/dev/null || true
fi

# Generate self-signed TLS certificate if TLS is enabled and files are missing
if is_true "$TLS_ENABLED"; then
    CERT_DIR=$(dirname "$TLS_CERT_FILE")
    KEY_DIR=$(dirname "$TLS_KEY_FILE")
    mkdir -p "$CERT_DIR" "$KEY_DIR"
    if [ ! -f "$TLS_CERT_FILE" ] || [ ! -f "$TLS_KEY_FILE" ]; then
        echo "[*] Generating self-signed TLS certificate (RSA 2048, SHA-256, CN=$CERT_CN)..."
        openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
            -keyout "$TLS_KEY_FILE" \
            -out "$TLS_CERT_FILE" \
            -subj "/CN=${CERT_CN}" \
            -addext "subjectAltName=DNS:${SERVER_NAME},DNS:irc_inspircd,DNS:localhost,IP:127.0.0.1" \
            >/dev/null 2>&1
        chmod 600 "$TLS_KEY_FILE"
        chmod 644 "$TLS_CERT_FILE"
        echo "[+] Certificate saved to $TLS_CERT_FILE"
    fi
    FP=$(openssl x509 -in "$TLS_CERT_FILE" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || true)
    if [ -n "$FP" ]; then
        FP_HEX=$(printf '%s' "$FP" | tr -d ':' | tr 'A-F' 'a-f')
        echo "[*] TLS SHA-256 Fingerprint:"
        echo "    $FP"
        echo "[*] WeeChat tls_fingerprint:"
        echo "    $FP_HEX"
    fi
else
    echo "[!] WARNING: TLS is DISABLED — traffic is NOT encrypted!"
fi

# Initialize SQLite user database if auth is enabled
if is_true "$AUTH_ENABLED"; then
    python3 /manage_users.py --db "$USER_DB_PATH" init

    if [ -n "${INITIAL_USER:-}" ] && [ -n "${INITIAL_PASS:-}" ]; then
        EXISTS=$(python3 -c 'import os, sys; sys.path.insert(0, "/"); import user_db; users = [u["username"].lower() for u in user_db.list_users(os.environ["USER_DB_PATH"])]; print("1" if os.environ["INITIAL_USER"].strip().lower() in users else "0")')
        if [ "$EXISTS" != "1" ]; then
            printf '%s\n' "$INITIAL_PASS" | python3 /manage_users.py --db "$USER_DB_PATH" add "$INITIAL_USER" --password-stdin --note "initial"
        fi
    fi

    USER_COUNT=$(python3 /manage_users.py --db "$USER_DB_PATH" count)
    if [ "$USER_COUNT" = "0" ]; then
        GEN_PASS=$(python3 -c 'import secrets; print(secrets.token_urlsafe(16))')
        printf '%s\n' "$GEN_PASS" | python3 /manage_users.py --db "$USER_DB_PATH" add "admin" --password-stdin --note "auto-generated"
        echo "======================================================="
        echo "  [!] Baza była pusta — utworzono domyślne konto:"
        echo "      Login: admin"
        echo "      Hasło: $GEN_PASS"
        echo "  Zmień je poleceniem:"
        echo "      docker exec -it irc_inspircd python3 /manage_users.py passwd admin"
        echo "======================================================="
    fi
else
    echo "[!] WARNING: Auth gate is DISABLED — anyone can join without logging in!"
fi

echo "[*] Launching IRC Proxy on port $IRC_PORT..."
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

# Launch original InspIRCd entrypoint in background (listening strictly on 127.0.0.1:6668)
echo "[*] Launching InspIRCd core on internal 127.0.0.1:6668..."
/entrypoint.sh "$@" &
INSP_PID=$!

wait "$INSP_PID"
cleanup
