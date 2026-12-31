# Serwer IRC po sieci Tor (TLS + logowanie jak na Libera.Chat + rotujące MOTD)

Kompletny stos Docker Compose uruchamiający:
1. **InspIRCd (IRC Server)** dostępny wyłącznie przez wewnętrzne proxy (`127.0.0.1:6668`).
2. **Proxy szyfrujące i uwierzytelniające (`motd_rotator.py`)**, które:
   - szyfruje cały ruch sieciowy przez **TLS 1.2+** (również pomiędzy kontenerem `tor` a `inspircd` — w Wiresharku nie widać treści żadnych wiadomości, nicków ani haseł),
   - wymaga logowania **jak na Libera.Chat** (`IRCv3 SASL PLAIN` lub `PASS login:haslo`) przed jakimkolwiek połączeniem z InspIRCd — niezalogowanych w ogóle nie przepuszcza,
   - sprawdza konta w bazie **SQLite** (`/data/users.db`, hasła hashowane `PBKDF2-HMAC-SHA256` z losową solą), zarządzanej na żywo bez restartu serwera,
   - rotuje pliki `.txt` z katalogu `motds/` przy każdym logowaniu (z podziałem linii bezpiecznym dla UTF-8 / Braille art).
3. **Opcjonalny Tor Hidden Service (`.onion`)** uruchamiany przez profil Docker Compose (`COMPOSE_PROFILES=tor`), z możliwością wyłączenia i użycia własnego Tora.

---

## ⚙️ Szybki start (kreator konfiguracji)

```bash
./setup.sh
```

Kreator zapyta Cię o:
1. **Logowanie (`AUTH_ENABLED`)** — włączone / wyłączone (wymaga `SASL PLAIN` lub `PASS login:haslo`).
2. **Szyfrowanie (`TLS_ENABLED`)** — włączone / wyłączone (cały ruch szyfrowany TLS 1.2+).
3. **Tor z Dockera (`COMPOSE_PROFILES=tor`)** — czy uruchamiać kontener `irc_tor`, czy chcesz udostępnić serwer własnym Torem.
4. **Port IRC** (domyślnie `6697` dla TLS, `6667` bez TLS) oraz adres bindowania (`127.0.0.1` lub `0.0.0.0`).
5. **Nazwę serwera / CN certyfikatu** (domyślnie `irc.tor.local`).

Możesz też podać opcje z linii poleceń, np.:
```bash
./setup.sh --auth=on --tls=on --tor=off --port=6697 --up
```

Albo skopiować `.env.example` do `.env`, ustawić wartości ręcznie i uruchomić:
```bash
cp .env.example .env
docker compose up -d --build
```

---

## 📋 Opcje w `.env`

| Zmienna | Domyślnie | Opis |
|---|---|---|
| `AUTH_ENABLED` | `true` | `true` = blokuje niezalogowanych (SASL PLAIN / PASS); `false` = otwarty dostęp |
| `TLS_ENABLED` | `true` | `true` = cały ruch szyfrowany TLS 1.2+ (auto-generowany certyfikat w wolumenie `irc_certs`); `false` = plaintext |
| `COMPOSE_PROFILES` | `tor` | `tor` = uruchamia kontener Tor z Dockera; puste = bez Tora z Dockera (możesz podpiąć własnego) |
| `IRC_PORT` | `6697` | Port IRC (`6697` standard TLS, `6667` bez TLS) |
| `IRC_BIND_HOST` | `127.0.0.1` | `127.0.0.1` = tylko lokalnie / Tor; `0.0.0.0` = także LAN/zewnętrzne IP |
| `SERVER_NAME` | `irc.tor.local` | Nazwa serwera w komunikatach IRC i SAN certyfikatu |
| `AUTH_TIMEOUT` | `60` | Czas (w sekundach) na zalogowanie po połączeniu |
| `AUTH_MAX_ATTEMPTS` | `3` | Maksymalna liczba błędnych prób SASL przed rozłączeniem |
| `INITIAL_USER` / `INITIAL_PASS` | *(puste)* | Opcjonalne konto zakładane przy pierwszym uruchomieniu |

> **Pierwsze konto:** Jeśli `AUTH_ENABLED=true`, baza jest pusta i nie podano `INITIAL_USER`/`INITIAL_PASS`, przy pierwszym starcie serwer utworzy konto `admin` z losowym hasłem i wypisze je w logach (`docker logs irc_inspircd`). Możesz je od razu zmienić przez `./manage.sh passwd admin`.

---

## 👥 Zarządzanie bazą użytkowników (na żywo, bez restartu)

Z poziomu hosta (wrapper na `docker exec`):
```bash
./manage.sh list             # lista kont (status, data utworzenia, ostatnie logowanie)
./manage.sh add kuba         # dodaj użytkownika (zapyta o hasło)
./manage.sh passwd kuba      # zmień hasło
./manage.sh disable kuba     # tymczasowo zablokuj konto
./manage.sh enable kuba      # odblokuj konto
./manage.sh del kuba         # usuń konto
./manage.sh verify kuba      # sprawdź poprawność loginu i hasła
```

Lub bezpośrednio w kontenerze:
```bash
docker exec -it irc_inspircd python3 /manage_users.py list
```

Dodatkowe informacje:
```bash
./manage.sh cert             # pokaż fingerprint TLS (SHA-256) + gotowe komendy do WeeChat / HexChat
./manage.sh export-cert      # skopiuj server.crt z kontenera na hosta (domyślnie ./server.crt)
./manage.sh onion            # pokaż adres .onion (gdy działa Tor z Dockera)
./manage.sh logs             # podgląd logów na żywo
```

### Samodzielna zmiana hasła przez użytkownika (w kliencie IRC)

Po zalogowaniu każdy użytkownik może sam zmienić swoje hasło przez lokalnego `NickServ` (wiadomość jest przechwytywana w proxy i **nie trafia** do InspIRCd ani na żaden kanał):

```text
/msg NickServ SET PASSWORD <stare_haslo> <nowe_haslo>
```
*(krótsza wersja: `/msg NickServ PASSWD <stare_haslo> <nowe_haslo>`)*

Pozostałe komendy:
```text
/msg NickServ INFO   # pokazuje nazwę zalogowanego konta
/msg NickServ HELP   # krótka pomoc
```

Po zmianie hasła zaktualizuj je w ustawieniach SASL / `PASS` swojego klienta IRC.

> Baza SQLite (`/data/users.db`) i certyfikat TLS (`/certs/server.crt`, `/certs/server.key`) są zapisywane w trwałych wolumenach Dockera (`irc_data`, `irc_certs`), więc nie znikają po restarcie kontenera.
> Chcesz użyć własnego certyfikatu? Zamontuj własne pliki pod `/certs/server.crt` i `/certs/server.key`.

---

## 🧅 Użycie własnego Tora (bez Tora z Dockera)

1. Ustaw w `.env`: `COMPOSE_PROFILES=` (albo uruchom `./setup.sh --tor=off`).
2. Uruchom serwer: `docker compose up -d --build`.
3. W swoim lokalnym `/etc/tor/torrc` dodaj:
   ```text
   HiddenServiceDir /var/lib/tor/irc_service/
   HiddenServicePort 6697 127.0.0.1:6697
   ```
   (Dostosuj port, jeśli zmieniłeś `IRC_PORT`.)
4. Przeładuj Tora — cały ruch między Twoim Torem a kontenerem nadal będzie szyfrowany przez TLS.

---

## 💬 Jak się połączyć (WeeChat i HexChat)

Szybko możesz też wypisać gotowe komendy z Twoim aktualnym fingerprintem:
```bash
./manage.sh cert
```

### WeeChat

#### 1. Dodanie serwera i opcjonalnego proxy Tor (SOCKS5)
```text
# Jeśli łączysz się przez Tora z Dockera:
/proxy add tor socks5 127.0.0.1 9050
/server add test <TWOJ_ADRES>.onion/6697 -tls
/set irc.server.test.proxy "tor"

# Jeśli łączysz się lokalnie bez Tora:
/server add test 127.0.0.1/6697 -tls
```

#### 2. Zaufanie certyfikatowi (wybierz jedną z opcji)

- **Opcja A — przypięcie fingerprintu SHA-256 (zalecane):**
  ```bash
  # W terminalu (skopiuj wynik):
  ./manage.sh cert | grep -i '^sha256 fingerprint=' | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'
  ```
  ```text
  # W WeeChacie:
  /set irc.server.test.tls on
  /set irc.server.test.tls_verify on
  /set irc.server.test.tls_fingerprint "<WKLEJ_FINGERPRINT_BEZ_DWUKROPKOW>"
  ```
  *(Jeśli starszy WeeChat/GnuTLS nadal zgłasza nieznanego wystawcę, ustaw też `/set irc.server.test.tls_verify off` — fingerprint i tak chroni przed MITM. W starszym WeeChacie prefiks to `ssl_` zamiast `tls_`.)*

- **Opcja B — import pliku `.crt` do WeeChata:**
  ```bash
  mkdir -p ~/.config/weechat/tls
  ./manage.sh export-cert ~/.config/weechat/tls/irc_tor_kuby.crt
  ```
  ```text
  /set weechat.network.gnutls_ca_user "%h/tls/irc_tor_kuby.crt"
  /set irc.server.test.tls on
  /set irc.server.test.tls_verify on
  ```
  *(Uwaga: przy `tls_verify on` i połączeniu po IP `127.0.0.1` lub `.onion` GnuTLS sprawdza też SAN w certyfikacie — dla `.onion` najwygodniejsze jest przypięcie `tls_fingerprint` z Opcji A.)*

#### 3. Logowanie (SASL PLAIN lub `PASS`)
```text
/set irc.server.test.sasl_mechanism plain
/set irc.server.test.sasl_username <LOGIN>
/set irc.server.test.sasl_password <HASLO>
/save
/connect test
```
*(Alternatywnie zamiast SASL: `/set irc.server.test.password "<LOGIN>:<HASLO>"`.)*

---

### HexChat

#### 1. Zaufanie certyfikatowi (wybierz jedną z opcji)

- **Opcja A — systemowy magazyn CA (bez wyłączania sprawdzania):**
  ```bash
  ./manage.sh export-cert ./server.crt
  ```
  - **Fedora / RHEL:**
    ```bash
    sudo cp ./server.crt /etc/pki/ca-trust/source/anchors/irc_tor_kuby.crt
    sudo update-ca-trust
    ```
  - **Debian / Ubuntu:**
    ```bash
    sudo cp ./server.crt /usr/local/share/ca-certificates/irc_tor_kuby.crt
    sudo update-ca-certificates
    ```
  - **Arch Linux:**
    ```bash
    sudo trust anchor --store ./server.crt
    ```
  *(Uwaga: katalog `~/.config/hexchat/certs/` w HexChacie służy do certyfikatów **klienta**, nie do zaufanych certyfikatów **serwera**.)*

- **Opcja B — najprościej (dla self-signed / `.onion`):**
  Otwórz **Lista sieci** (`Ctrl + S`) → **Edytuj** → zaznacz:
  - **Use SSL for all the servers on this network**
  - **Accept invalid SSL certificates**

#### 2. Konfiguracja połączenia i logowania
- **Serwer:** `<TWOJ_ADRES>.onion/6697` (lub `127.0.0.1/6697` lokalnie)
- **Ustawienia proxy (jeśli Tor z Dockera):** *Ustawienia → Preferencje → Sieć → Serwer proxy*: Typ `Socks5`, Host `127.0.0.1`, Port `9050`
- **Logowanie (SASL):** *Lista sieci → Edytuj → Metoda logowania*: **`SASL (username + password)`**, podaj swój login i hasło z bazy.
- **Alternatywnie (`PASS`):** w polu *Hasło serwera* wpisz `<LOGIN>:<HASLO>`.

---

## 🔒 Szybka weryfikacja szyfrowania i blokady

- Sprawdzenie certyfikatu i szyfrowanego połączenia:
  ```bash
  openssl s_client -connect 127.0.0.1:6697 -crlf
  ```
  Zobaczysz baner logowania; wpisanie np. `JOIN #test` lub `NICK test` + `USER test 0 * :t` bez zalogowania zostanie zablokowane i rozłączone.
- W **Wiresharku** na interfejsie `lo` / `docker0` / `br-*` cały ruch na porcie `6697` jest widoczny wyłącznie jako **TLSv1.2/TLSv1.3 Application Data** (brak czytelnych komend IRC, nicków, haseł czy wiadomości).

---

## 📁 Struktura projektu

```text
├── docker-compose.yml       # Stos Docker Compose (inspircd + opcjonalny profil tor)
├── Dockerfile               # Obraz InspIRCd z Pythonem, OpenSSL i blokadą portów bezpośrednich
├── entrypoint.sh            # Generowanie certyfikatu TLS, inicjalizacja bazy i start usług
├── motd_rotator.py          # Proxy TLS + bramka logowania (Libera-style) + rotacja MOTD
├── user_db.py               # Moduł SQLite z hashowaniem PBKDF2-HMAC-SHA256
├── manage_users.py          # CLI do zarządzania bazą kont wewnątrz kontenera
├── manage.sh                # Wygodny wrapper na hoście (użytkownicy, cert, onion, logi)
├── setup.sh                 # Interaktywny kreator konfiguracji (.env) i startu
├── .env.example             # Przykładowa konfiguracja z opisami
└── motds/                   # Katalog na pliki MOTD (.txt)
```
