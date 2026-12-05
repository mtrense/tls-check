-- Client-to-server only, STARTTLS required.
pidfile = "/tmp/prosody.pid"
log = { { levels = { min = "info" }, to = "console" } }
modules_enabled = { "saslauth", "tls", "disco", "ping" }
modules_disabled = { "s2s" }
c2s_require_encryption = true
VirtualHost "localhost"
    ssl = { certificate = "/etc/prosody/certs/localhost.crt", key = "/etc/prosody/certs/localhost.key" }
