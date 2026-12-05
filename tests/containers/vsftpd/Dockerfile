# vsftpd with explicit FTPS (`AUTH TLS`) on port 21 and a self-signed certificate for `localhost`;
# `-ossl_enable=NO` turns TLS off (see compose.yml).
FROM alpine:3.22
RUN apk add --no-cache vsftpd openssl \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=localhost \
      -addext subjectAltName=DNS:localhost \
      -keyout /etc/vsftpd/key.pem -out /etc/vsftpd/cert.pem
COPY vsftpd.conf /etc/vsftpd/vsftpd.conf
EXPOSE 21
CMD ["vsftpd", "/etc/vsftpd/vsftpd.conf"]
