#!/usr/bin/env bash
set -euo pipefail

CONTAINER="${IRC_CONTAINER:-irc_inspircd}"
TOR_CONTAINER="${IRC_TOR_CONTAINER:-irc_tor}"

usage() {
    cat <<'EOF'
Użycie: ./manage.sh <polecenie> [argumenty]

Zarządzanie bazą użytkowników:
  list                     Wyświetl wszystkich użytkowników
  add <login>              Dodaj nowego użytkownika (pyta o hasło)
  passwd <login>           Zmień hasło użytkownika
  del <login>              Usuń użytkownika
  enable <login>           Odblokuj konto użytkownika
  disable <login>          Zablokuj konto użytkownika
  verify <login>           Sprawdź login i hasło

Informacje o serwerze:
  cert                     Wyświetl fingerprint TLS (SHA-256) i gotowe komendy do WeeChat / HexChat
  export-cert [plik]       Skopiuj certyfikat server.crt z kontenera na hosta (domyślnie ./server.crt)
  onion                    Wyświetl adres .onion (jeśli Tor z Dockera działa)
  logs                     Podgląd logów serwera na żywo
EOF
}

if [ "$#" -lt 1 ]; then
    usage
    exit 1
fi

cmd="$1"
shift

case "$cmd" in
    list|add|passwd|del|delete|rm|enable|disable|verify)
        if [ -t 0 ] && [ -t 1 ]; then
            exec docker exec -it "$CONTAINER" python3 /manage_users.py "$cmd" "$@"
        else
            exec docker exec -i "$CONTAINER" python3 /manage_users.py "$cmd" "$@"
        fi
        ;;
    cert|fingerprint)
        CERT_INFO="$(docker exec "$CONTAINER" openssl x509 -in /certs/server.crt -noout -subject -dates -fingerprint -sha256)"
        FP_COLON="$(printf '%s\n' "$CERT_INFO" | grep -i '^sha256 fingerprint=' | cut -d= -f2)"
        FP_HEX="$(printf '%s' "$FP_COLON" | tr -d ':' | tr 'A-F' 'a-f')"
        printf '%s\n' "$CERT_INFO"
        echo ""
        echo "Fingerprint (WeeChat, bez dwukropków):"
        echo "  $FP_HEX"
        echo ""
        echo "--- WeeChat (przypięcie fingerprintu — zalecane) ---"
        echo "  /set irc.server.test.tls on"
        echo "  /set irc.server.test.tls_verify on"
        echo "  /set irc.server.test.tls_fingerprint \"$FP_HEX\""
        echo "  /set irc.server.test.sasl_mechanism plain"
        echo "  /set irc.server.test.sasl_username <LOGIN>"
        echo "  /set irc.server.test.sasl_password <HASLO>"
        echo "  /save"
        echo ""
        echo "--- WeeChat (alternatywnie: import pliku .crt) ---"
        echo "  mkdir -p ~/.config/weechat/tls && ./manage.sh export-cert ~/.config/weechat/tls/irc_tor_kuby.crt"
        echo "  /set weechat.network.gnutls_ca_user \"%h/tls/irc_tor_kuby.crt\""
        echo ""
        echo "--- HexChat ---"
        echo "  1) Najprościej: Lista sieci (Ctrl+S) -> Edytuj -> zaznacz 'Use SSL for all the servers' oraz 'Accept invalid SSL certificates'"
        echo "     (Metoda logowania: SASL (username + password), Port: 6697)"
        echo "  2) Z zaufaniem systemowym CA: ./manage.sh export-cert ./server.crt"
        echo "     Debian/Ubuntu: sudo cp ./server.crt /usr/local/share/ca-certificates/irc_tor_kuby.crt && sudo update-ca-certificates"
        echo "     Fedora/RHEL:   sudo cp ./server.crt /etc/pki/ca-trust/source/anchors/irc_tor_kuby.crt && sudo update-ca-trust"
        echo "     Arch Linux:    sudo trust anchor --store ./server.crt"
        ;;
    export-cert)
        OUT="${1:-./server.crt}"
        docker cp "$CONTAINER:/certs/server.crt" "$OUT"
        chmod 644 "$OUT"
        echo "[+] Zapisano certyfikat do: $OUT"
        ;;
    onion)
        exec docker exec "$TOR_CONTAINER" cat /var/lib/tor/hidden_service/hostname
        ;;
    logs)
        exec docker logs -f "$CONTAINER"
        ;;
    -h|--help|help)
        usage
        ;;
    *)
        echo "[!] Nieznane polecenie: $cmd" >&2
        usage
        exit 1
        ;;
esac
