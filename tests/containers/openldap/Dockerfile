# OpenLDAP (slapd) with StartTLS on port 389 and a self-signed certificate for `localhost`;
# `without-tls.conf` turns TLS off (see compose.yml).
FROM alpine:3.22
RUN apk add --no-cache openldap openldap-back-mdb openssl \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=localhost \
      -addext subjectAltName=DNS:localhost \
      -keyout /etc/openldap/key.pem -out /etc/openldap/cert.pem \
 && mkdir -p /run/openldap /var/lib/openldap/openldap-data
COPY slapd.conf without-tls.conf /etc/openldap/
EXPOSE 389
CMD ["slapd", "-d", "none", "-h", "ldap:///", "-f", "/etc/openldap/slapd.conf"]
