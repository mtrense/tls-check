# OpenSSL `s_server` with a deliberately weak legacy configuration for the raw probe tests: TLS 1.0–1.3,
# security level 0 (NULL and anonymous suites, SHA-1 signatures), 1024-bit DHE, server preference. Alpine's
# OpenSSL is built without SSLv3, compression, 3DES and RC4, so those cannot be tested here.
FROM alpine:3.22
RUN apk add --no-cache openssl \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=localhost \
      -addext subjectAltName=DNS:localhost -keyout /etc/key.pem -out /etc/cert.pem \
 && openssl dhparam -out /etc/dh1024.pem 1024
EXPOSE 4433
CMD ["openssl", "s_server", "-accept", "4433", "-www", "-cert", "/etc/cert.pem", "-key", "/etc/key.pem", \
     "-dhparam", "/etc/dh1024.pem", "-cipher", "ALL:eNULL:@SECLEVEL=0", "-serverpref"]
