# vsftpd with explicit FTPS (`AUTH TLS`) on port 21 and a self-signed certificate for `localhost`;
# `-ossl_enable=NO` turns TLS off (see compose.yml). Runs in inetd mode under busybox `tcpsvd` (one fresh
# vsftpd per connection): vsftpd 3.0.5's standalone listener (`listen=YES`) segfaults now and then after a
# few connections (exit 139; ~1 in 5 runs locally, both vsftpd tests failed on GitHub's runners).
FROM alpine:3.22
RUN apk add --no-cache vsftpd openssl busybox-extras \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=localhost \
      -addext subjectAltName=DNS:localhost \
      -keyout /etc/vsftpd/key.pem -out /etc/vsftpd/cert.pem
COPY vsftpd.conf /etc/vsftpd/vsftpd.conf
EXPOSE 21
CMD ["tcpsvd", "-E", "0.0.0.0", "21", "vsftpd", "/etc/vsftpd/vsftpd.conf"]
