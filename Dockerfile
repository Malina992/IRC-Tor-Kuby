FROM inspircd/inspircd-docker:latest

USER root

# Install Python 3 (proxy + user DB CLI) and OpenSSL (auto-generated TLS certs)
RUN apk add --no-cache python3 openssl

# Rebind InspIRCd default listeners strictly to loopback so ALL external traffic
# must pass through the TLS-terminating, auth-gated proxy (and never hits port 6697/6667 directly).
RUN python3 -c '\
import re, pathlib; \
p = pathlib.Path("/conf/inspircd.conf"); \
txt = p.read_text(encoding="utf-8"); \
txt = re.sub(r"<bind\b([^>]*?)address=\"(?:\*|)\"([^>]*?)port=\"6667\"([^>]*)>", "<bind\\1address=\"127.0.0.1\"\\2port=\"6668\"\\3>", txt); \
txt = re.sub(r"<bind\b([^>]*?)address=\"(?:\*|)\"([^>]*?)port=\"6697\"([^>]*)>", "<bind\\1address=\"127.0.0.1\"\\2port=\"16697\"\\3>", txt); \
txt = re.sub(r"<bind\b([^>]*?)address=\"(?:\*|)\"([^>]*?)port=\"7000\"([^>]*)>", "<bind\\1address=\"127.0.0.1\"\\2port=\"7000\"\\3>", txt); \
p.write_text(txt, encoding="utf-8")'

# Exempt localhost (proxy) from connectban and connflood to prevent Z-line bans.
# All client connections arrive at InspIRCd from 127.0.0.1 via the proxy,
# so without this exemption, rapid reconnections would ban the proxy IP and block everyone.
RUN printf '\n# Exempt proxy (localhost) from connection flood and ban protections\n\
<connect name="proxy" allow="127.0.0.0/8" useconnectban="no" useconnflood="no" limit="65535" globalmax="65535" localmax="65535">\n\
\n# Raise connectban thresholds as extra safety net\n\
<connectban threshold="100" period="30" banmessage="Too many connections" duration="1m">\n' >> /conf/inspircd.conf

# Erase the default cat and whale docker.motd
RUN echo "Tor IRC Server" > /conf/docker.motd

# Create persistent directories for user DB and TLS certificates
RUN mkdir -p /data /certs && chown -R inspircd:inspircd /data /certs && chmod 700 /data /certs

# Install proxy, user DB modules, CLI tool, and custom entrypoint
COPY user_db.py /user_db.py
COPY manage_users.py /manage_users.py
COPY motd_rotator.py /motd_rotator.py
COPY entrypoint.sh /entrypoint-custom.sh
RUN chmod +x /user_db.py /manage_users.py /motd_rotator.py /entrypoint-custom.sh

USER inspircd

ENTRYPOINT ["/entrypoint-custom.sh"]
