# Prosody (XMPP client-to-server) with STARTTLS on port 5222 and a self-signed certificate for
# `localhost`; `without-tls.cfg.lua` turns TLS off (see compose.yml).
FROM alpine:3.22
RUN apk add --no-cache prosody openssl \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=localhost \
      -addext subjectAltName=DNS:localhost \
      -keyout /etc/prosody/certs/localhost.key -out /etc/prosody/certs/localhost.crt \
 && chown prosody /etc/prosody/certs/localhost.key
COPY prosody.cfg.lua without-tls.cfg.lua /etc/prosody/
USER prosody
EXPOSE 5222
CMD ["prosody", "-F"]
