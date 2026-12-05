-- Client-to-server only, no TLS (no `tls` module, no certificate).
pidfile = "/tmp/prosody.pid"
log = { { levels = { min = "info" }, to = "console" } }
modules_enabled = { "saslauth", "disco", "ping" }
modules_disabled = { "s2s", "tls" }
c2s_require_encryption = false
VirtualHost "localhost"
