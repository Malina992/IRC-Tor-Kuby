#!/usr/bin/env python3
import asyncio
import glob
import os
import re
import shutil
import sys

BACKEND_HOST = os.getenv('INSP_BACKEND_HOST', '127.0.0.1')
BACKEND_PORT = int(os.getenv('INSP_BACKEND_PORT', '6668'))
LISTEN_PORT = int(os.getenv('ROTATOR_LISTEN_PORT', '6667'))
MOTD_DIR = os.getenv('MOTD_DIR', '/motds')

# Global counter for sequential rotation across all logins
motd_counter = 0

def natural_sort_key(s):
    """Sort strings containing numbers naturally (e.g. motd2 before motd10)."""
    return [int(text) if text.isdigit() else text.lower() for text in re.split(r'(\d+)', s)]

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

def parse_irc_line(line_str):
    """
    Robust IRCv3 line parser:
    Handles optional message tags (@tag1=val;tag2 ...) and optional prefix (:server.name).
    Returns (tags_str, prefix, command, params).
    """
    tags = None
    prefix = None
    rest = line_str

    # IRCv3 tags
    if rest.startswith('@'):
        if ' ' in rest:
            tags, rest = rest.split(' ', 1)
            tags = tags[1:] # strip leading '@'
        else:
            return None, None, rest, []

    # Prefix (server name or nick)
    if rest.startswith(':'):
        if ' ' in rest:
            prefix, rest = rest.split(' ', 1)
            prefix = prefix[1:] # strip leading ':'
        else:
            return tags, None, rest, []

    # Command and arguments
    parts = rest.split(' ')
    command = parts[0]
    params = parts[1:]
    return tags, prefix, command, params

async def handle_client(client_reader, client_writer):
    client_addr = client_writer.get_extra_info('peername')

    # Connect to local InspIRCd backend with retries (in case of startup delay)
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
        try:
            client_writer.close()
            await client_writer.wait_closed()
        except Exception:
            pass
        return

    # Client-specific MOTD cache so /MOTD within the same session remains consistent
    assigned_motd = None

    async def client_to_backend():
        try:
            while True:
                data = await client_reader.read(4096)
                if not data:
                    break
                backend_writer.write(data)
                await backend_writer.drain()
        except Exception:
            pass
        finally:
            try:
                backend_writer.close()
            except Exception:
                pass

    async def backend_to_client():
        nonlocal assigned_motd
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
                    server_name = prefix or "irc.example.com"
                    nick = params[0] if params else "*"

                    # RPL_MOTDSTART (375) or ERR_NOMOTD (422)
                    if command in ('375', '422'):
                        in_motd = (command == '375')

                        # Allocate next rotating MOTD on client login
                        if assigned_motd is None:
                            assigned_motd = get_next_motd()
                            print(f"[+] Login detected for '{nick}' ({client_addr}): assigned '{assigned_motd[0]}'", flush=True)

                        motd_name, motd_lines = assigned_motd

                        # 1. Send 375 Start of MOTD
                        start_msg = f"{tag_prefix}:{server_name} 375 {nick} :- {server_name} Message of the Day -\r\n"
                        client_writer.write(start_msg.encode('utf-8'))

                        # 2. Send custom MOTD lines (split long lines to fit IRC max line lengths)
                        for mline in motd_lines:
                            if not mline:
                                client_writer.write(f"{tag_prefix}:{server_name} 372 {nick} : \r\n".encode('utf-8'))
                                continue

                            # Slice line into safe chunks (< 380 chars)
                            idx = 0
                            while idx < len(mline):
                                chunk = mline[idx:idx + 380]
                                idx += 380
                                client_writer.write(f"{tag_prefix}:{server_name} 372 {nick} :- {chunk}\r\n".encode('utf-8'))

                        # 3. If replacing 422, send 376 End of MOTD now
                        if command == '422':
                            end_msg = f"{tag_prefix}:{server_name} 376 {nick} :End of message of the day.\r\n"
                            client_writer.write(end_msg.encode('utf-8'))

                        await client_writer.drain()
                        continue

                    # Swallow backend's own 372 lines while in MOTD
                    elif command == '372' and in_motd:
                        continue

                    # End of MOTD from backend (376)
                    elif command == '376' and in_motd:
                        in_motd = False
                        end_msg = f"{tag_prefix}:{server_name} 376 {nick} :End of message of the day.\r\n"
                        client_writer.write(end_msg.encode('utf-8'))
                        await client_writer.drain()
                        continue

                    # Forward all other lines untouched
                    client_writer.write(line_bytes + b'\r\n')
                    await client_writer.drain()
        except Exception:
            pass
        finally:
            try:
                client_writer.close()
            except Exception:
                pass

    await asyncio.gather(client_to_backend(), backend_to_client())

async def main():
    print(f"[*] Starting MOTD Rotator on port {LISTEN_PORT} -> {BACKEND_HOST}:{BACKEND_PORT}", flush=True)
    print(f"[*] Monitoring MOTD directory: {MOTD_DIR}", flush=True)

    # host=None binds to both IPv4 (0.0.0.0) and IPv6 (::) dual-stack
    server = await asyncio.start_server(handle_client, host=None, port=LISTEN_PORT)
    async with server:
        await server.serve_forever()

if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
