#!/usr/bin/env python3
"""
IRC Reverse Proxy with:
- Optional TLS 1.2+ encryption (all network traffic encrypted)
- Optional Libera-style strict login gate (IRCv3 SASL PLAIN & PASS login:password)
  backed by a live SQLite database (no unauthenticated client reaches InspIRCd)
- Dynamic round-robin MOTD rotation from MOTD_DIR (UTF-8 byte-safe chunking)
"""
import asyncio
import base64
import glob
import os
import re
import shutil
import ssl
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import user_db


def env_bool(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None or val.strip() == '':
        return default
    return val.strip().lower() in ('1', 'true', 'yes', 'on', 'tak', 't')


BACKEND_HOST = os.getenv('INSP_BACKEND_HOST', '127.0.0.1')
BACKEND_PORT = int(os.getenv('INSP_BACKEND_PORT', '6668'))
LISTEN_PORT = int(os.getenv('ROTATOR_LISTEN_PORT', os.getenv('IRC_PORT', '6697')))
SERVER_NAME = os.getenv('SERVER_NAME', 'irc.tor.local').strip() or 'irc.tor.local'
MOTD_DIR = os.getenv('MOTD_DIR', '/motds')

TLS_ENABLED = env_bool('TLS_ENABLED', True)
TLS_CERT_FILE = os.getenv('TLS_CERT_FILE', '/certs/server.crt')
TLS_KEY_FILE = os.getenv('TLS_KEY_FILE', '/certs/server.key')

AUTH_ENABLED = env_bool('AUTH_ENABLED', True)
USER_DB_PATH = os.getenv('USER_DB_PATH', '/data/users.db')
AUTH_TIMEOUT = float(os.getenv('AUTH_TIMEOUT', '60'))
AUTH_MAX_ATTEMPTS = max(1, int(os.getenv('AUTH_MAX_ATTEMPTS', '3')))
AUTH_FAIL_DELAY = max(0.0, float(os.getenv('AUTH_FAIL_DELAY', '1.0')))
MIN_PASSWORD_LEN = max(1, int(os.getenv('MIN_PASSWORD_LEN', '6')))
NICKSERV_MAX_FAILS = max(1, int(os.getenv('NICKSERV_MAX_FAILS', '5')))

MAX_PREAUTH_LINE_BYTES = 4096
MAX_SASL_B64_LEN = 4096
IRC_MOTD_CHUNK_BYTES = 380

# Global counter for sequential rotation across all logins
motd_counter = 0


def natural_sort_key(s):
    """Sort strings containing numbers naturally (e.g. motd2 before motd10)."""
    return [int(text) if text.isdigit() else text.lower() for text in re.split(r'(\d+)', s)]


def chunk_utf8(text: str, max_bytes: int = IRC_MOTD_CHUNK_BYTES) -> list[str]:
    """Split text into UTF-8 chunks without exceeding max_bytes or splitting characters."""
    chunks = []
    cur = []
    cur_bytes = 0
    for ch in text:
        ch_bytes = len(ch.encode('utf-8'))
        if cur and cur_bytes + ch_bytes > max_bytes:
            chunks.append(''.join(cur))
            cur = [ch]
            cur_bytes = ch_bytes
        else:
            cur.append(ch)
            cur_bytes += ch_bytes
    if cur:
        chunks.append(''.join(cur))
    return chunks


def get_next_motd():
    """
    Finds all .txt files in MOTD_DIR, picks the next one in round-robin sequence,
    and returns (filename, list_of_lines).
    """
    global motd_counter
    try:
        pattern = os.path.join(MOTD_DIR, '*.txt')
        files = [
            f for f in glob.glob(pattern)
            if os.path.isfile(f) and not os.path.basename(f).startswith('.') and 'Zone.Identifier' not in f
        ]
        files.sort(key=natural_sort_key)
    except Exception as e:
        print(f"[!] Error reading MOTD directory {MOTD_DIR}: {e}", flush=True)
        files = []

    if not files:
        return "default", ["Welcome to the Tor IRC Server!"]

    selected_file = files[motd_counter % len(files)]
    motd_counter += 1

    try:
        with open(selected_file, 'r', encoding='utf-8', errors='replace') as f:
            lines = f.read().splitlines()
    except Exception as e:
        print(f"[!] Error reading file {selected_file}: {e}", flush=True)
        lines = [f"Error reading MOTD file: {os.path.basename(selected_file)}"]

    # Also sync to inspircd conf files if writable
    for target in ('/inspircd/conf/docker.motd', '/conf/docker.motd'):
        try:
            shutil.copyfile(selected_file, target)
        except Exception:
            pass

    return os.path.basename(selected_file), lines


def parse_irc_line(line_str: str):
    """
    Robust IRCv3 line parser:
    Handles optional message tags (@tag1=val;tag2 ...), optional prefix (:server.name),
    command, and params (preserving trailing parameter starting with ':' as a single element).
    Returns (tags_str, prefix, command, params).
    """
    tags = None
    prefix = None
    rest = line_str

    if rest.startswith('@'):
        if ' ' in rest:
            tags, rest = rest.split(' ', 1)
            tags = tags[1:]
        else:
            return None, None, rest, []

    if rest.startswith(':'):
        if ' ' in rest:
            prefix, rest = rest.split(' ', 1)
            prefix = prefix[1:]
        else:
            return tags, None, rest, []

    rest = rest.lstrip(' ')
    if not rest:
        return tags, prefix, '', []

    params = []
    if ' :' in rest:
        head, trailing = rest.split(' :', 1)
        parts = head.split(' ')
        command = parts[0]
        params = [p for p in parts[1:] if p != '']
        params.append(trailing)
    else:
        parts = rest.split(' ')
        command = parts[0]
        params = [p for p in parts[1:] if p != '']

    return tags, prefix, command, params


async def send_irc(writer: asyncio.StreamWriter, line: str) -> None:
    writer.write((line + '\r\n').encode('utf-8', errors='replace'))
    await writer.drain()


async def read_irc_line(reader: asyncio.StreamReader, max_bytes: int = MAX_PREAUTH_LINE_BYTES) -> bytes | None:
    """
    Read a single line terminated by LF (with optional preceding CR).
    Returns None on EOF. Raises ValueError if line exceeds max_bytes.
    """
    buf = bytearray()
    while True:
        chunk = await reader.readline()
        # readline() stops at '\n' or EOF; bound memory using limit on StreamReader too.
        if not chunk:
            if buf:
                return bytes(buf).rstrip(b'\r')
            return None
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError("Line too long")
        if buf.endswith(b'\n'):
            return bytes(buf[:-1]).rstrip(b'\r')


def decode_sasl_plain(b64_payload: str) -> tuple[str, str] | None:
    """
    Decode RFC 4616 SASL PLAIN payload: authzid \\0 authcid \\0 password.
    Returns (authcid, password) or None if malformed/mismatched authzid.
    """
    try:
        raw = base64.b64decode(b64_payload.encode('ascii'), validate=True)
    except Exception:
        return None
    parts = raw.split(b'\x00')
    if len(parts) != 3:
        return None
    try:
        authzid = parts[0].decode('utf-8')
        authcid = parts[1].decode('utf-8')
        password = parts[2].decode('utf-8')
    except UnicodeDecodeError:
        return None
    if not authcid or not password:
        return None
    if authzid and authzid.lower() != authcid.lower():
        return None
    return authcid, password


async def run_auth_gate(client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter, client_addr) -> tuple[bool, str | None, list[bytes]]:
    """
    Strict Libera.Chat-style pre-authentication gate.
    Runs entirely in the proxy BEFORE any connection to InspIRCd is opened.
    Returns (authenticated, canonical_username, buffered_registration_lines).
    """
    nick = '*'
    pending_nick_line: bytes | None = None
    pending_user_line: bytes | None = None
    pending_pass: str | None = None

    cap_negotiating = False
    cap_ls_version = 301
    sasl_acked = False
    awaiting_sasl_mech = False
    sasl_b64_buf = ''

    authenticated = False
    auth_user: str | None = None
    failed_attempts = 0
    saw_any_data = False

    async def reject_and_close(reason: str, numeric_line: str | None = None):
        if numeric_line:
            await send_irc(client_writer, numeric_line)
        await send_irc(client_writer, f"ERROR :Closing Link: {SERVER_NAME} ({reason})")

    async def send_logged_in(canonical: str, is_sasl: bool):
        display_nick = nick if nick != '*' else canonical
        await send_irc(
            client_writer,
            f":{SERVER_NAME} 900 {display_nick} {display_nick}!~user@authenticated {canonical} :You are now logged in as {canonical}"
        )
        if is_sasl:
            await send_irc(client_writer, f":{SERVER_NAME} 903 {display_nick} :SASL authentication successful")
        else:
            await send_irc(client_writer, f":{SERVER_NAME} NOTICE {display_nick} :*** You are now logged in as {canonical}")

    # Send Libera-style connection banner immediately upon accept.
    # For pure TCP port probes (nc -z), write errors are caught cleanly.
    try:
        await send_irc(client_writer, f":{SERVER_NAME} NOTICE * :*** Looking up your hostname...")
        await send_irc(client_writer, f":{SERVER_NAME} NOTICE * :*** Authentication required on this server.")
        await send_irc(client_writer, f":{SERVER_NAME} NOTICE * :*** Log in using SASL PLAIN or PASS <login>:<haslo>.")
    except (ConnectionError, OSError):
        return False, None, []

    loop = asyncio.get_running_loop()
    deadline = loop.time() + AUTH_TIMEOUT

    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            print(f"[-] Auth timeout for {client_addr}", flush=True)
            try:
                await reject_and_close("Authentication timeout")
            except (ConnectionError, OSError):
                pass
            return False, None, []

        try:
            line_bytes = await asyncio.wait_for(read_irc_line(client_reader), timeout=remaining)
        except asyncio.TimeoutError:
            print(f"[-] Auth timeout for {client_addr}", flush=True)
            try:
                await reject_and_close("Authentication timeout")
            except (ConnectionError, OSError):
                pass
            return False, None, []
        except (ValueError, asyncio.LimitOverrunError):
            print(f"[-] Pre-auth line too long from {client_addr}", flush=True)
            try:
                await reject_and_close("Line too long")
            except (ConnectionError, OSError):
                pass
            return False, None, []
        except (ConnectionError, OSError):
            return False, None, []

        if line_bytes is None:
            # Silent disconnect (e.g., healthcheck or client cancelled)
            return False, None, []

        if not line_bytes:
            continue

        saw_any_data = True
        line_str = line_bytes.decode('utf-8', errors='replace')
        _, _, command, params = parse_irc_line(line_str)
        cmd = command.upper()

        # Keepalive / quit
        if cmd == 'PING':
            token = params[0] if params else SERVER_NAME
            await send_irc(client_writer, f":{SERVER_NAME} PONG {SERVER_NAME} :{token}")
            continue
        if cmd == 'PONG':
            continue
        if cmd == 'QUIT':
            try:
                await send_irc(client_writer, f"ERROR :Closing Link: {SERVER_NAME} (Client Quit)")
            except (ConnectionError, OSError):
                pass
            return False, None, []

        # CAP negotiation (IRCv3.1 / 3.2)
        if cmd == 'CAP' and params:
            sub = params[0].upper()
            if sub == 'LS':
                cap_negotiating = True
                if len(params) >= 2 and params[1].isdigit():
                    cap_ls_version = int(params[1])
                cap_list = 'sasl=PLAIN' if cap_ls_version >= 302 else 'sasl'
                await send_irc(client_writer, f":{SERVER_NAME} CAP {nick} LS :{cap_list}")
                continue
            elif sub == 'LIST':
                active = 'sasl' if sasl_acked else ''
                await send_irc(client_writer, f":{SERVER_NAME} CAP {nick} LIST :{active}")
                continue
            elif sub == 'REQ':
                cap_negotiating = True
                req_str = params[1] if len(params) >= 2 else ''
                req_caps = [c for c in req_str.split() if c]
                if req_caps and all(c.lstrip('-').lower() == 'sasl' for c in req_caps):
                    sasl_acked = not any(c.startswith('-') for c in req_caps)
                    await send_irc(client_writer, f":{SERVER_NAME} CAP {nick} ACK :{' '.join(req_caps)}")
                else:
                    await send_irc(client_writer, f":{SERVER_NAME} CAP {nick} NAK :{' '.join(req_caps)}")
                continue
            elif sub == 'END':
                cap_negotiating = False
                # If already authenticated via SASL and we have NICK+USER, enter server
                if authenticated and pending_nick_line and pending_user_line:
                    return True, auth_user, [pending_nick_line, pending_user_line]
                # If client sent PASS instead of SASL, validate now if NICK+USER are ready
                if not authenticated and pending_nick_line and pending_user_line:
                    if pending_pass is not None:
                        ok, canonical = await verify_pass_credentials(pending_pass, nick)
                        if ok and canonical:
                            authenticated = True
                            auth_user = canonical
                            print(f"[+] Auth OK (PASS) for '{canonical}' (nick='{nick}', {client_addr})", flush=True)
                            await send_logged_in(canonical, is_sasl=False)
                            return True, auth_user, [pending_nick_line, pending_user_line]
                        else:
                            print(f"[-] Auth FAIL (PASS) for nick='{nick}' ({client_addr})", flush=True)
                            await asyncio.sleep(AUTH_FAIL_DELAY)
                            await reject_and_close(
                                "Access denied: invalid credentials",
                                f":{SERVER_NAME} 464 {nick} :Password incorrect"
                            )
                            return False, None, []
                    else:
                        print(f"[-] Unauthenticated login blocked for nick='{nick}' ({client_addr})", flush=True)
                        await reject_and_close(
                            "Authentication required. Use SASL PLAIN or PASS login:password",
                            f":{SERVER_NAME} 904 {nick} :Authentication required on this server"
                        )
                        return False, None, []
                continue

        # SASL AUTHENTICATE
        if cmd == 'AUTHENTICATE':
            arg = params[0] if params else ''
            if awaiting_sasl_mech:
                if arg == '*':
                    awaiting_sasl_mech = False
                    sasl_b64_buf = ''
                    await send_irc(client_writer, f":{SERVER_NAME} 906 {nick} :SASL authentication aborted")
                    continue
                if arg != '+':
                    sasl_b64_buf += arg
                if len(sasl_b64_buf) > MAX_SASL_B64_LEN:
                    awaiting_sasl_mech = False
                    sasl_b64_buf = ''
                    await send_irc(client_writer, f":{SERVER_NAME} 905 {nick} :SASL message too long")
                    continue
                # RFC: chunks of exactly 400 bytes indicate continuation
                if len(arg) == 400:
                    continue

                b64_data = sasl_b64_buf
                awaiting_sasl_mech = False
                sasl_b64_buf = ''

                creds = decode_sasl_plain(b64_data)
                if not creds:
                    failed_attempts += 1
                    print(f"[-] Auth FAIL (SASL malformed) from {client_addr} (attempt {failed_attempts}/{AUTH_MAX_ATTEMPTS})", flush=True)
                    await asyncio.sleep(AUTH_FAIL_DELAY)
                    await send_irc(client_writer, f":{SERVER_NAME} 904 {nick} :SASL authentication failed")
                else:
                    login, password = creds
                    ok, canonical = await asyncio.to_thread(user_db.verify_user, login, password, USER_DB_PATH)
                    if ok and canonical:
                        authenticated = True
                        auth_user = canonical
                        print(f"[+] Auth OK (SASL) for '{canonical}' (nick='{nick}', {client_addr})", flush=True)
                        await send_logged_in(canonical, is_sasl=True)
                        if not cap_negotiating and pending_nick_line and pending_user_line:
                            return True, auth_user, [pending_nick_line, pending_user_line]
                        continue
                    failed_attempts += 1
                    print(f"[-] Auth FAIL (SASL) for '{login}' ({client_addr}, attempt {failed_attempts}/{AUTH_MAX_ATTEMPTS})", flush=True)
                    await asyncio.sleep(AUTH_FAIL_DELAY)
                    await send_irc(client_writer, f":{SERVER_NAME} 904 {nick} :SASL authentication failed")

                if failed_attempts >= AUTH_MAX_ATTEMPTS:
                    await reject_and_close("Too many failed authentication attempts")
                    return False, None, []
                continue

            mech = arg.upper()
            if mech == 'PLAIN':
                awaiting_sasl_mech = True
                sasl_b64_buf = ''
                await send_irc(client_writer, "AUTHENTICATE +")
            else:
                await send_irc(client_writer, f":{SERVER_NAME} 908 {nick} PLAIN :are available SASL mechanisms")
                await send_irc(client_writer, f":{SERVER_NAME} 904 {nick} :SASL authentication failed")
            continue

        # PASS <login:password> or PASS <password>
        if cmd == 'PASS':
            # Store raw password without logging it
            pending_pass = params[0] if params else ''
            continue

        # NICK / USER (buffered until authenticated)
        if cmd == 'NICK' and params:
            nick = params[0]
            pending_nick_line = line_bytes + b'\r\n'
        elif cmd == 'USER' and params:
            pending_user_line = line_bytes + b'\r\n'
        else:
            # Strictly block JOIN, PRIVMSG, LIST, WHO, NOTICE, MOTD, etc. before login
            await send_irc(client_writer, f":{SERVER_NAME} 451 {nick} :You have not registered (authentication required)")
            continue

        # If CAP negotiation is not active and both NICK and USER arrived, finalize now
        if not cap_negotiating and pending_nick_line and pending_user_line:
            if authenticated:
                return True, auth_user, [pending_nick_line, pending_user_line]
            if pending_pass is not None:
                ok, canonical = await verify_pass_credentials(pending_pass, nick)
                if ok and canonical:
                    authenticated = True
                    auth_user = canonical
                    print(f"[+] Auth OK (PASS) for '{canonical}' (nick='{nick}', {client_addr})", flush=True)
                    await send_logged_in(canonical, is_sasl=False)
                    return True, auth_user, [pending_nick_line, pending_user_line]
                else:
                    print(f"[-] Auth FAIL (PASS) for nick='{nick}' ({client_addr})", flush=True)
                    await asyncio.sleep(AUTH_FAIL_DELAY)
                    await reject_and_close(
                        "Access denied: invalid credentials",
                        f":{SERVER_NAME} 464 {nick} :Password incorrect"
                    )
                    return False, None, []
            else:
                if saw_any_data:
                    print(f"[-] Unauthenticated login blocked for nick='{nick}' ({client_addr})", flush=True)
                await reject_and_close(
                    "Authentication required. Use SASL PLAIN or PASS login:password",
                    f":{SERVER_NAME} 464 {nick} :Authentication required (SASL PLAIN or PASS login:password)"
                )
                return False, None, []


async def verify_pass_credentials(pass_value: str, nick: str) -> tuple[bool, str | None]:
    """Verify PASS value formatted as 'login:password' (preferred) or 'password' (uses NICK)."""
    if ':' in pass_value:
        login, password = pass_value.split(':', 1)
    else:
        if nick == '*':
            return False, None
        login, password = nick, pass_value
    return await asyncio.to_thread(user_db.verify_user, login, password, USER_DB_PATH)


async def handle_client(client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter):
    client_addr = client_writer.get_extra_info('peername')
    auth_user = None
    buffered_lines: list[bytes] = []

    try:
        if AUTH_ENABLED:
            ok, auth_user, buffered_lines = await run_auth_gate(client_reader, client_writer, client_addr)
            if not ok:
                return

        # Connect to local InspIRCd backend ONLY after auth passes (or if auth disabled)
        backend_reader = None
        backend_writer = None
        for _ in range(30):
            try:
                backend_reader, backend_writer = await asyncio.open_connection(BACKEND_HOST, BACKEND_PORT)
                break
            except (ConnectionRefusedError, OSError):
                await asyncio.sleep(0.5)

        if not backend_writer:
            print(f"[!] Failed to connect to InspIRCd backend at {BACKEND_HOST}:{BACKEND_PORT}", flush=True)
            return

        # Replay buffered NICK/USER lines to InspIRCd backend (PASS is intentionally NOT forwarded)
        for line in buffered_lines:
            backend_writer.write(line)
        if buffered_lines:
            await backend_writer.drain()

        # Client-specific MOTD cache so /MOTD within the same session remains consistent
        assigned_motd = None
        current_nick = auth_user or '*'
        if buffered_lines:
            _, _, bcmd, bparams = parse_irc_line(buffered_lines[0].decode('utf-8', errors='replace'))
            if bcmd.upper() == 'NICK' and bparams:
                current_nick = bparams[0]
        client_write_lock = asyncio.Lock()
        nickserv_fails = 0

        async def write_client(raw_bytes: bytes):
            async with client_write_lock:
                client_writer.write(raw_bytes)
                await client_writer.drain()

        async def send_nickserv_notice(text: str):
            msg = f":NickServ!services@{SERVER_NAME} NOTICE {current_nick} :{text}\r\n"
            await write_client(msg.encode('utf-8', errors='replace'))

        async def handle_nickserv_message(text: str):
            nonlocal nickserv_fails
            parts = text.strip().split()
            if not parts or parts[0].upper() == 'HELP':
                await send_nickserv_notice("=== NickServ — zarządzanie kontem ===")
                await send_nickserv_notice("Zmiana hasła: /msg NickServ SET PASSWORD <stare_haslo> <nowe_haslo>")
                await send_nickserv_notice("Krótka wersja: /msg NickServ PASSWD <stare_haslo> <nowe_haslo>")
                await send_nickserv_notice("Info o koncie: /msg NickServ INFO")
                return

            sub0 = parts[0].upper()
            if sub0 == 'INFO':
                await send_nickserv_notice(f"Zalogowano jako konto: {auth_user}")
                return

            old_pw = None
            new_pw = None
            if sub0 == 'PASSWD':
                if len(parts) != 3:
                    await send_nickserv_notice("Użycie: /msg NickServ PASSWD <stare_haslo> <nowe_haslo> (bez spacji w haśle)")
                    return
                old_pw, new_pw = parts[1], parts[2]
            elif sub0 == 'SET' and len(parts) >= 2 and parts[1].upper() == 'PASSWORD':
                if len(parts) != 4:
                    await send_nickserv_notice("Użycie: /msg NickServ SET PASSWORD <stare_haslo> <nowe_haslo> (bez spacji w haśle)")
                    return
                old_pw, new_pw = parts[2], parts[3]
            else:
                await send_nickserv_notice("Nieznana komenda. Wpisz: /msg NickServ HELP")
                return

            if nickserv_fails >= NICKSERV_MAX_FAILS:
                await send_nickserv_notice("Zbyt wiele błędnych prób w tej sesji. Rozłącz się i zaloguj ponownie.")
                return

            ok, _ = await asyncio.to_thread(user_db.verify_user, auth_user, old_pw, USER_DB_PATH, False)
            if not ok:
                nickserv_fails += 1
                print(f"[-] Password change FAIL for '{auth_user}' ({client_addr}, attempt {nickserv_fails}/{NICKSERV_MAX_FAILS})", flush=True)
                await asyncio.sleep(AUTH_FAIL_DELAY)
                await send_nickserv_notice("Błąd: nieprawidłowe obecne hasło.")
                return

            if len(new_pw) < MIN_PASSWORD_LEN:
                await send_nickserv_notice(f"Błąd: nowe hasło musi mieć co najmniej {MIN_PASSWORD_LEN} znaków.")
                return

            if new_pw == old_pw:
                await send_nickserv_notice("Błąd: nowe hasło musi różnić się od obecnego.")
                return

            try:
                updated = await asyncio.to_thread(user_db.set_password, auth_user, new_pw, USER_DB_PATH)
            except ValueError as exc:
                await send_nickserv_notice(f"Błąd: {exc}")
                return

            if updated:
                nickserv_fails = 0
                print(f"[+] Password changed by user '{auth_user}' via NickServ ({client_addr})", flush=True)
                await send_nickserv_notice(f"Hasło dla konta '{auth_user}' zostało zmienione.")
                await send_nickserv_notice("Pamiętaj, aby zaktualizować je w swoim kliencie IRC (SASL / PASS).")
            else:
                await send_nickserv_notice("Błąd: nie znaleziono konta w bazie.")

        async def client_to_backend():
            buffer = b''
            try:
                while True:
                    if not (AUTH_ENABLED and auth_user):
                        data = await client_reader.read(4096)
                        if not data:
                            break
                        backend_writer.write(data)
                        await backend_writer.drain()
                        continue

                    data = await client_reader.read(4096)
                    if not data:
                        break
                    buffer += data
                    while b'\n' in buffer:
                        line_bytes, buffer = buffer.split(b'\n', 1)
                        line_bytes = line_bytes.rstrip(b'\r')
                        if not line_bytes:
                            continue
                        line_str = line_bytes.decode('utf-8', errors='replace')
                        _, _, cmd, params = parse_irc_line(line_str)
                        cmd_u = cmd.upper()

                        # Intercept messages to NickServ locally so passwords NEVER leave the proxy
                        if cmd_u in ('PRIVMSG', 'NOTICE') and len(params) >= 1 and params[0].lower() == 'nickserv':
                            text = params[1] if len(params) >= 2 else ''
                            if cmd_u == 'PRIVMSG':
                                await handle_nickserv_message(text)
                            continue

                        backend_writer.write(line_bytes + b'\r\n')
                        await backend_writer.drain()

                    if len(buffer) > MAX_PREAUTH_LINE_BYTES * 2:
                        buffer = b''
            except (ConnectionError, OSError, asyncio.CancelledError):
                pass
            finally:
                try:
                    backend_writer.close()
                except Exception:
                    pass

        async def backend_to_client():
            nonlocal assigned_motd, current_nick
            buffer = b''
            in_motd = False

            try:
                while True:
                    data = await backend_reader.read(4096)
                    if not data:
                        break
                    buffer += data
                    while b'\r\n' in buffer:
                        line_bytes, buffer = buffer.split(b'\r\n', 1)
                        line_str = line_bytes.decode('utf-8', errors='replace')

                        tags, prefix, command, params = parse_irc_line(line_str)
                        tag_prefix = f"@{tags} " if tags else ""
                        server_name = prefix or SERVER_NAME
                        nick = params[0] if params else "*"

                        # Keep track of the client's current nick for NickServ replies
                        if command == '001' and params:
                            current_nick = params[0]
                        elif command.upper() == 'NICK' and prefix and params:
                            prefix_nick = prefix.split('!', 1)[0]
                            if prefix_nick.lower() == current_nick.lower():
                                current_nick = params[0]

                        # RPL_MOTDSTART (375) or ERR_NOMOTD (422)
                        if command in ('375', '422'):
                            in_motd = (command == '375')

                            if assigned_motd is None:
                                assigned_motd = get_next_motd()
                                user_info = f", account='{auth_user}'" if auth_user else ""
                                print(
                                    f"[+] Login detected for '{nick}' ({client_addr}{user_info}): assigned '{assigned_motd[0]}'",
                                    flush=True,
                                )

                            _, motd_lines = assigned_motd

                            chunks = [f"{tag_prefix}:{server_name} 375 {nick} :- {server_name} Message of the Day -\r\n".encode('utf-8')]
                            for mline in motd_lines:
                                if not mline:
                                    chunks.append(f"{tag_prefix}:{server_name} 372 {nick} : \r\n".encode('utf-8'))
                                    continue

                                for chunk in chunk_utf8(mline, IRC_MOTD_CHUNK_BYTES):
                                    chunks.append(
                                        f"{tag_prefix}:{server_name} 372 {nick} :- {chunk}\r\n".encode('utf-8')
                                    )

                            if command == '422':
                                chunks.append(f"{tag_prefix}:{server_name} 376 {nick} :End of message of the day.\r\n".encode('utf-8'))

                            await write_client(b''.join(chunks))
                            continue

                        elif command == '372' and in_motd:
                            continue

                        elif command == '376' and in_motd:
                            in_motd = False
                            end_msg = f"{tag_prefix}:{server_name} 376 {nick} :End of message of the day.\r\n"
                            await write_client(end_msg.encode('utf-8'))
                            continue

                        await write_client(line_bytes + b'\r\n')
            except (ConnectionError, OSError, asyncio.CancelledError):
                pass
            finally:
                try:
                    client_writer.close()
                except Exception:
                    pass

        t1 = asyncio.create_task(client_to_backend())
        t2 = asyncio.create_task(backend_to_client())
        done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

        try:
            backend_writer.close()
            await backend_writer.wait_closed()
        except Exception:
            pass
    finally:
        try:
            client_writer.close()
            await client_writer.wait_closed()
        except Exception:
            pass


def build_ssl_context() -> ssl.SSLContext | None:
    if not TLS_ENABLED:
        return None
    if not (os.path.isfile(TLS_CERT_FILE) and os.path.isfile(TLS_KEY_FILE)):
        print(f"[!] TLS enabled, but certificate or key missing: {TLS_CERT_FILE} / {TLS_KEY_FILE}", flush=True)
        sys.exit(1)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # Disable TLS compression (CRIME) if available
    if hasattr(ssl, 'OP_NO_COMPRESSION'):
        ctx.options |= ssl.OP_NO_COMPRESSION
    ctx.load_cert_chain(certfile=TLS_CERT_FILE, keyfile=TLS_KEY_FILE)
    return ctx


async def main():
    if AUTH_ENABLED:
        user_db.init_db(USER_DB_PATH)
        cnt = user_db.count_users(USER_DB_PATH)
        print(f"[*] Auth Gate: ENABLED (Libera-style SASL PLAIN + PASS login:password)", flush=True)
        print(f"[*] User DB: {USER_DB_PATH} ({cnt} account(s))", flush=True)
    else:
        print("[!] Auth Gate: DISABLED (open access)", flush=True)

    ssl_ctx = build_ssl_context()
    if ssl_ctx:
        print(f"[*] TLS Encryption: ENABLED (TLS 1.2+, cert={TLS_CERT_FILE})", flush=True)
    else:
        print("[!] TLS Encryption: DISABLED (plaintext traffic!)", flush=True)

    print(f"[*] Starting IRC Proxy on port {LISTEN_PORT} -> {BACKEND_HOST}:{BACKEND_PORT}", flush=True)
    print(f"[*] Monitoring MOTD directory: {MOTD_DIR}", flush=True)

    # host=None binds to both IPv4 (0.0.0.0) and IPv6 (::) dual-stack
    server = await asyncio.start_server(
        handle_client,
        host=None,
        port=LISTEN_PORT,
        ssl=ssl_ctx,
        limit=MAX_PREAUTH_LINE_BYTES * 2,
    )
    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
