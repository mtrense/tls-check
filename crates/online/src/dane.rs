//! DANE (RFC 6698, RFC 7671): where the TLSA records of a service are published. The records are looked
//! up with [`TlsaLookup`](tls_check_net::TlsaLookup) ([`Dns`](tls_check_net::Dns), DNSSEC-validated).

/// The name of the TLSA records of a TCP service: `_<port>._tcp.<host>` (lowercase, without trailing dot).
/// CNAMEs of `host` are not expanded first (RFC 7671 §7): the resolver follows a CNAME of the TLSA name only.
pub fn tlsa_name(host: &str, port: u16) -> String {
    format!("_{port}._tcp.{}", host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_of_host_and_port() {
        assert_eq!(tlsa_name("Mail.Example.com.", 25), "_25._tcp.mail.example.com");
        assert_eq!(tlsa_name("example.com", 443), "_443._tcp.example.com");
    }
}
