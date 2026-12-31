#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="$SCRIPT_DIR/.env"

# Defaults
AUTH_ENABLED="true"
TLS_ENABLED="true"
TOR_ENABLED="true"
IRC_PORT=""
IRC_BIND_HOST="127.0.0.1"
SERVER_NAME="irc.tor.local"
START_NOW=""
INTERACTIVE="true"

usage() {
    cat <<'EOF'
Użycie: ./setup.sh [opcje]

Konfiguruje plik .env i opcjonalnie uruchamia serwer IRC-Tor-Kuby w Dockerze.
Bez argumentów uruchamia kreator interaktywny.

Opcje:
  --auth=on|off          Wymagane logowanie (SASL PLAIN / PASS login:haslo)
  --tls=on|off           Szyfrowanie całego ruchu (TLS 1.2+)
  --tor=on|off           Uruchom Tor Hidden Service z Dockera
  --port=NUM             Port IRC (domyślnie: 6697 z TLS, 6667 bez TLS)
  --bind=IP              Adres hosta (domyślnie: 127.0.0.1; np. 0.0.0.0 dla LAN)
  --server-name=NAME     Nazwa serwera IRC i CN certyfikatu TLS
  --up                   Od razu uruchom 'docker compose up -d --build'
  --no-up                Tylko zapisz .env (nie uruchamiaj Dockera)
  -h, --help             Pokaż tę pomoc
EOF
}

parse_onoff() {
    case "${1,,}" in
        on|true|1|yes|tak|t) echo "true" ;;
        off|false|0|no|nie|n) echo "false" ;;
        *) echo "[!] Nieprawidłowa wartość: $1 (użyj on/off)" >&2; exit 1 ;;
    esac
}

if [ "$#" -gt 0 ]; then
    INTERACTIVE="false"
    for arg in "$@"; do
        case "$arg" in
            --auth=*) AUTH_ENABLED="$(parse_onoff "${arg#*=}")" ;;
            --tls=*) TLS_ENABLED="$(parse_onoff "${arg#*=}")" ;;
            --tor=*) TOR_ENABLED="$(parse_onoff "${arg#*=}")" ;;
            --port=*) IRC_PORT="${arg#*=}" ;;
            --bind=*) IRC_BIND_HOST="${arg#*=}" ;;
            --server-name=*) SERVER_NAME="${arg#*=}" ;;
            --up) START_NOW="true" ;;
            --no-up) START_NOW="false" ;;
            -h|--help) usage; exit 0 ;;
            *) echo "[!] Nieznana opcja: $arg" >&2; usage; exit 1 ;;
        esac
    done
fi

ask_bool() {
    local prompt="$1"
    local default="$2"
    local hint="[T/n]"
    [ "$default" = "false" ] && hint="[t/N]"
    local ans
    while true; do
        read -r -p "$prompt $hint: " ans
        ans="${ans:-}"
        if [ -z "$ans" ]; then
            echo "$default"
            return
        fi
        case "${ans,,}" in
            t|tak|y|yes|1) echo "true"; return ;;
            n|nie|no|0) echo "false"; return ;;
            *) echo "  Wpisz 't' (tak) lub 'n' (nie)." ;;
        esac
    done
}

if [ "$INTERACTIVE" = "true" ]; then
    echo "======================================================="
    echo "  Konfiguracja serwera IRC-Tor-Kuby"
    echo "======================================================="
    AUTH_ENABLED="$(ask_bool "1. Czy włączyć wymagane logowanie (jak Libera: SASL / PASS)?" "true")"
    TLS_ENABLED="$(ask_bool "2. Czy włączyć szyfrowanie TLS (cały ruch sieciowy)?" "true")"
    TOR_ENABLED="$(ask_bool "3. Czy uruchomić Tor z Dockera (Hidden Service .onion)?" "true")"

    default_port="6697"
    [ "$TLS_ENABLED" = "false" ] && default_port="6667"
    read -r -p "4. Port IRC [$default_port]: " port_in
    IRC_PORT="${port_in:-$default_port}"

    read -r -p "5. Adres bindowania na hoście (127.0.0.1=lokalnie/Tor, 0.0.0.0=LAN) [127.0.0.1]: " bind_in
    IRC_BIND_HOST="${bind_in:-127.0.0.1}"

    read -r -p "6. Nazwa serwera IRC / CN certyfikatu [irc.tor.local]: " sname_in
    SERVER_NAME="${sname_in:-irc.tor.local}"
fi

if [ -z "$IRC_PORT" ]; then
    if [ "$TLS_ENABLED" = "true" ]; then
        IRC_PORT="6697"
    else
        IRC_PORT="6667"
    fi
fi

if ! [[ "$IRC_PORT" =~ ^[0-9]+$ ]] || [ "$IRC_PORT" -lt 1 ] || [ "$IRC_PORT" -gt 65535 ]; then
    echo "[!] Nieprawidłowy port: $IRC_PORT" >&2
    exit 1
fi

COMPOSE_PROFILES=""
[ "$TOR_ENABLED" = "true" ] && COMPOSE_PROFILES="tor"

cat > "$ENV_FILE" <<EOF
# Wygenerowano przez ./setup.sh
AUTH_ENABLED=$AUTH_ENABLED
TLS_ENABLED=$TLS_ENABLED
COMPOSE_PROFILES=$COMPOSE_PROFILES
IRC_PORT=$IRC_PORT
IRC_BIND_HOST=$IRC_BIND_HOST
SERVER_NAME=$SERVER_NAME
CERT_CN=$SERVER_NAME
AUTH_TIMEOUT=60
AUTH_MAX_ATTEMPTS=3
INITIAL_USER=
INITIAL_PASS=
EOF
chmod 600 "$ENV_FILE"

echo ""
echo "[+] Zapisano konfigurację w $ENV_FILE:"
echo "    Logowanie (AUTH_ENABLED): $AUTH_ENABLED"
echo "    Szyfrowanie (TLS_ENABLED): $TLS_ENABLED"
echo "    Tor z Dockera:             $TOR_ENABLED (COMPOSE_PROFILES='$COMPOSE_PROFILES')"
echo "    Port / bind:               $IRC_BIND_HOST:$IRC_PORT"
echo "    Nazwa serwera:             $SERVER_NAME"

if [ "$TOR_ENABLED" = "false" ]; then
    echo ""
    echo "[i] Tor z Dockera wyłączony. Aby wystawić serwer własnym Torem, dodaj do /etc/tor/torrc:"
    echo "    HiddenServiceDir /var/lib/tor/irc_service/"
    echo "    HiddenServicePort $IRC_PORT 127.0.0.1:$IRC_PORT"
fi

if [ "$INTERACTIVE" = "true" ] && [ -z "$START_NOW" ]; then
    echo ""
    START_NOW="$(ask_bool "Czy uruchomić teraz serwer (docker compose up -d --build)?" "true")"
fi

if [ "$START_NOW" = "true" ]; then
    echo ""
    echo "[*] Uruchamiam Docker Compose..."
    (cd "$SCRIPT_DIR" && docker compose up -d --build)

    if [ "$AUTH_ENABLED" = "true" ] && [ "$INTERACTIVE" = "true" ]; then
        echo ""
        if [ "$(ask_bool "Czy chcesz od razu dodać własne konto użytkownika do bazy?" "true")" = "true" ]; then
            read -r -p "Login: " new_user
            if [ -n "$new_user" ]; then
                docker exec -it irc_inspircd python3 /manage_users.py add "$new_user"
            fi
        fi
    fi

    echo ""
    echo "[+] Gotowe! Przydatne polecenia:"
    echo "    ./manage.sh list        # lista kont użytkowników"
    echo "    ./manage.sh add <login> # dodaj użytkownika"
    echo "    ./manage.sh cert        # pokaż fingerprint TLS SHA-256"
    [ "$TOR_ENABLED" = "true" ] && echo "    ./manage.sh onion       # pokaż adres .onion"
    echo "    docker logs -f irc_inspircd"
else
    echo ""
    echo "[i] Aby uruchomić serwer później, wpisz: docker compose up -d --build"
fi
