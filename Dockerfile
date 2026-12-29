FROM inspircd/inspircd-docker:latest

USER root

# Install Python 3 for the MOTD rotator proxy
RUN apk add --no-cache python3

# Change InspIRCd default client listener from 6667 to internal 127.0.0.1:6668
RUN sed -i 's/<bind address="" port="6667" type="clients">/<bind address="127.0.0.1" port="6668" type="clients">/g' /conf/inspircd.conf

# Exempt localhost (proxy) from connectban and connflood to prevent Z-line bans.
# All client connections arrive at InspIRCd from 127.0.0.1 via the MOTD proxy,
# so without this exemption, rapid reconnections would ban the proxy IP and block everyone.
RUN printf '\n# Exempt proxy (localhost) from connection flood and ban protections\n\
<connect name="proxy" allow="127.0.0.0/8" useconnectban="no" useconnflood="no" limit="65535" globalmax="65535" localmax="65535">\n\
\n# Raise connectban thresholds as extra safety net\n\
<connectban threshold="100" period="30" banmessage="Too many connections" duration="1m">\n' >> /conf/inspircd.conf

# Erase the default cat and whale docker.motd
RUN echo "Tor IRC Server" > /conf/docker.motd

# Install rotator and custom entrypoint
COPY motd_rotator.py /motd_rotator.py
COPY entrypoint.sh /entrypoint-custom.sh
RUN chmod +x /motd_rotator.py /entrypoint-custom.sh

USER inspircd

ENTRYPOINT ["/entrypoint-custom.sh"]
