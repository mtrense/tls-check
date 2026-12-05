# Postfix with STARTTLS on port 25 and a self-signed certificate for `localhost`.
FROM alpine:3.22
RUN apk add --no-cache postfix openssl \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=localhost \
      -addext subjectAltName=DNS:localhost \
      -keyout /etc/postfix/key.pem -out /etc/postfix/cert.pem \
 && postconf -e \
      myhostname=mail.localhost \
      maillog_file=/dev/stdout \
      smtpd_tls_security_level=may \
      smtpd_tls_cert_file=/etc/postfix/cert.pem \
      smtpd_tls_key_file=/etc/postfix/key.pem \
 && newaliases
EXPOSE 25
CMD ["postfix", "start-fg"]
