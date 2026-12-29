# Serwer IRC po sieci Tor z dynamicznie rotującym MOTD w Dockerze

Kompletny stos Docker Compose uruchamiający:
1. **InspIRCd (IRC Server)** zintegrowany z wewnętrznym proxy rotującym MOTD.
2. **Tor Hidden Service (.onion)** przekierowujący ruch na serwer IRC oraz udostępniający lokalny port SOCKS5 (`9050`).
3. **Katalog `motds/`**, do którego możesz wrzucać dowolną liczbę plików tekstowych `.txt` z dowolnymi nazwami (ASCII art, Unicode, teksty powitalne). Każde kolejne zalogowanie się dowolnej osoby na serwer powoduje wyświetlenie kolejnego MOTD z folderu (w pętli/sekwencyjnie).

---

## 🚀 Jak to działa?

- **Dynamiczna zmiana MOTD:** W kontenerze `inspircd` działa lekki proces proxy w Pythonie, który nasłuchuje na porcie `6667`, podczas gdy rdzeń InspIRCd nasłuchuje lokalnie na `127.0.0.1:6668`.
- **Wykrywanie logowania:** W momencie, gdy jakikolwiek użytkownik (lokalnie lub przez Tora) loguje się i serwer wysyła pakiet powitalny MOTD (`RPL_MOTDSTART` / `ERR_NOMOTD`), proxy przypisuje mu kolejny plik `.txt` z katalogu `motds/` i wysyła jego treść linia po linii.
- **Dodawanie plików w locie:** Proxy przeszukuje folder `/motds` przy każdym logowaniu. **Nie musisz restartować Dockera po dodaniu lub usunięciu plików `.txt`** – nowy plik zostanie automatycznie uwzględniony w rotacji.
- **Bezpieczeństwo i stabilność:** Healthchecki Dockera (`nc -z`) nie są traktowane jako logowania i nie "zużywają" MOTD. Długie linie są bezpiecznie dzielone, aby nie przekraczać limitów protokołu IRC.

---

## 📁 Struktura projektu

```text
├── docker-compose.yml       # Konfiguracja usług InspIRCd i Tor
├── Dockerfile               # Obraz IRC z Pythonem i rotatorem MOTD
├── entrypoint.sh            # Skrypt startowy kontenera IRC
├── motd_rotator.py          # Serce rotacji MOTD (proxy protokołu IRC)
└── motds/                   # FOLDER NA TWOJE MOTD
    ├── motd1.txt
    ├── motd2.txt
    ├── motd3.txt
    ├── motd4.txt
    └── motd5.txt
```

---

## 🛠️ Uruchomienie

1. Uruchomienie w tle (w katalogu projektu):
   ```bash
   docker compose up -d --build
   ```

2. Sprawdzenie adresu `.onion`:
   ```bash
   docker exec irc_tor cat /var/lib/tor/hidden_service/hostname
   ```
   *(Adres wyświetla się również w logach kontenera: `docker logs irc_tor`)*

3. Podgląd logowań i rotacji MOTD na żywo:
   ```bash
   docker logs -f irc_inspircd
   ```
   Zobaczysz komunikaty:
   ```text
   [+] Login detected for 'alice' (172.26.0.3): assigned 'motd1.txt'
   [+] Login detected for 'bob' (172.26.0.3): assigned 'motd2.txt'
   ```

4. Zatrzymanie serwera:
   ```bash
   docker compose down
   ```

---

## 💬 Jak połączyć się z serwerem IRC przez Tor?

Możesz użyć dowolnego klienta IRC obsługującego proxy SOCKS5 (np. **HexChat**, **WeeChat**, **Irssi**):

- **Proxy:** SOCKS5 na `127.0.0.1`, port `9050`
- **Host IRC:** `<twój_adres>.onion`
- **Port IRC:** `6667` (lub lokalnie `127.0.0.1:6667` bez Tora do testów)
