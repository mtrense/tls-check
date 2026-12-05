//! Structure of the chain as sent: issuer links, order, self-signed leaf, sent roots, extra and duplicate
//! certificates. Trust (which root completes the chain, missing intermediates) is not judged here.

use tls_check_model::{Finding, FindingId, Severity};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::FromDer;

/// Whether `cert` is issued by itself; see [`Certificate::self_signed`](tls_check_model::Certificate).
pub(crate) fn is_self_signed(cert: &X509Certificate<'_>) -> bool {
    let node = Node::new(0, &[], cert);
    issues(&node, &node)
}

/// Structure findings for a chain as sent by the server (DER, leaf first), in this order:
///
/// - `cert.self_signed` (`CRIT`): the leaf is self-signed;
/// - `cert.chain_order` (`WARN`): a certificate is sent before the one it issues (TLS 1.2 requires each
///   certificate to be followed by its issuer);
/// - `cert.chain_extra` (`WARN`) per certificate that issues neither the leaf nor another certificate of
///   the chain;
/// - `cert.chain_duplicate` (`INFO`) per certificate sent more than once;
/// - `cert.root_sent` (`INFO`) per self-signed certificate that belongs to the chain.
///
/// "Issues" means: the issuer's DER subject equals the certificate's DER issuer and, if both are present,
/// the issuer's subject key identifier equals the certificate's authority key identifier. Signatures are not
/// verified (that is part of trust validation), and alternative paths (cross-signed certificates) are all
/// part of the chain. Missing intermediates cannot be told apart from an unknown root without the trust
/// anchors, so they are left to trust validation. Unparseable certificates (`cert.unparseable`) are
/// skipped; without a parseable leaf nothing is reported. Certificates are numbered `#i` as sent.
pub fn check_structure<C: AsRef<[u8]>>(chain: &[C]) -> Vec<Finding> {
    let parsed: Vec<(usize, &[u8], X509Certificate<'_>)> = chain
        .iter()
        .enumerate()
        .filter_map(|(i, der)| {
            let der = der.as_ref();
            X509Certificate::from_der(der).ok().map(|(_, x509)| (i, der, x509))
        })
        .collect();
    if parsed.first().is_none_or(|(i, ..)| *i != 0) {
        return Vec::new();
    }
    let mut nodes: Vec<Node<'_>> = Vec::new();
    let mut duplicates = Vec::new();
    for (i, der, x509) in &parsed {
        let node = Node::new(*i, der, x509);
        match nodes.iter().find(|n| n.der == node.der) {
            Some(first) => duplicates.push(
                Finding::new(
                    FindingId::CertChainDuplicate,
                    Severity::Info,
                    format!("Certificate #{i} is sent twice (same as #{})", first.index),
                )
                .with_detail(format!("Subject: {}", node.subject_text)),
            ),
            None => nodes.push(node),
        }
    }

    let mut findings = Vec::new();
    let leaf = &nodes[0];
    if leaf.self_signed {
        findings.push(
            Finding::new(FindingId::CertSelfSigned, Severity::Crit, "Leaf certificate is self-signed")
                .with_detail(format!(
                    "Subject: {}; clients only accept it if it is installed as a trust anchor",
                    leaf.subject_text
                )),
        );
    }

    // Certificates connected to the leaf through issuer links; self-signed ones issue nothing further up.
    let mut connected = vec![false; nodes.len()];
    connected[0] = true;
    let mut changed = true;
    while changed {
        changed = false;
        for j in 1..nodes.len() {
            if !connected[j] && issues_connected(&nodes, &connected, j, |_| true) {
                connected[j] = true;
                changed = true;
            }
        }
    }

    let out_of_order = (1..nodes.len()).any(|j| {
        connected[j] && !issues_connected(&nodes, &connected, j, |i| nodes[i].index < nodes[j].index)
    });
    if out_of_order {
        let sent: Vec<String> = nodes.iter().map(|n| format!("#{} {}", n.index, n.subject_text)).collect();
        findings.push(
            Finding::new(FindingId::CertChainOrder, Severity::Warn, "Certificate chain is not in order")
                .with_detail(format!(
                    "Sent: {}; each certificate must be followed by its issuer (TLS 1.2), some clients \
                     cannot build the chain otherwise",
                    sent.join(", ")
                )),
        );
    }

    for (node, _) in nodes.iter().zip(&connected).filter(|(_, connected)| !**connected) {
        findings.push(
            Finding::new(
                FindingId::CertChainExtra,
                Severity::Warn,
                format!("Certificate #{} is not part of the chain", node.index),
            )
            .with_detail(format!(
                "Subject: {}, issuer: {}; it issues neither the leaf nor any other certificate of the chain",
                node.subject_text, node.issuer_text
            )),
        );
    }
    findings.extend(duplicates);
    for (node, _) in
        nodes.iter().zip(&connected).skip(1).filter(|(n, connected)| **connected && n.self_signed)
    {
        findings.push(
            Finding::new(
                FindingId::CertRootSent,
                Severity::Info,
                format!("Root certificate #{} is sent", node.index),
            )
            .with_detail(format!(
                "Subject: {}; clients use the root from their own trust store, sending it only enlarges \
                     the handshake",
                node.subject_text
            )),
        );
    }
    findings
}

/// The topmost certificate reached from the leaf by following issuer links through the certificates sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChainTop {
    /// Position in the chain as sent.
    pub(crate) index: usize,
    pub(crate) subject: String,
    pub(crate) issuer: String,
    /// The DER-encoded issuer name (including the outer `SEQUENCE`).
    pub(crate) issuer_der: Vec<u8>,
    pub(crate) self_signed: bool,
}

/// Follows issuer links (as in [`check_structure`]) from the leaf through the certificates sent, preferring
/// the first issuer in sent order, until a self-signed certificate or one whose issuer was not sent.
/// `None` if the leaf is missing or unparseable.
pub(crate) fn chain_top<C: AsRef<[u8]>>(chain: &[C]) -> Option<ChainTop> {
    let all: Vec<Option<X509Certificate<'_>>> =
        chain.iter().map(|der| X509Certificate::from_der(der.as_ref()).ok().map(|(_, x509)| x509)).collect();
    let nodes: Vec<Node<'_>> = all
        .iter()
        .enumerate()
        .filter_map(|(i, x509)| x509.as_ref().map(|x509| Node::new(i, &[], x509)))
        .collect();
    nodes.first().filter(|node| node.index == 0)?;
    let mut visited = vec![false; nodes.len()];
    let mut current = 0;
    visited[0] = true;
    while !nodes[current].self_signed {
        let Some(next) = (0..nodes.len()).find(|&j| !visited[j] && issues(&nodes[j], &nodes[current])) else {
            break;
        };
        visited[next] = true;
        current = next;
    }
    let top = &nodes[current];
    Some(ChainTop {
        index: top.index,
        subject: top.subject_text.clone(),
        issuer: top.issuer_text.clone(),
        issuer_der: top.issuer.to_vec(),
        self_signed: top.self_signed,
    })
}

/// Whether `nodes[j]` issues a connected, not self-signed certificate other than itself that satisfies
/// `filter` (by position in `nodes`).
fn issues_connected(
    nodes: &[Node<'_>],
    connected: &[bool],
    j: usize,
    filter: impl Fn(usize) -> bool,
) -> bool {
    (0..nodes.len())
        .any(|i| i != j && connected[i] && !nodes[i].self_signed && filter(i) && issues(&nodes[j], &nodes[i]))
}

/// The parts of a certificate needed for issuer links.
struct Node<'a> {
    /// Position as sent.
    index: usize,
    der: &'a [u8],
    subject: &'a [u8],
    issuer: &'a [u8],
    subject_key_id: Option<&'a [u8]>,
    authority_key_id: Option<&'a [u8]>,
    subject_text: String,
    issuer_text: String,
    self_signed: bool,
}

impl<'a> Node<'a> {
    fn new(index: usize, der: &'a [u8], x509: &'a X509Certificate<'a>) -> Self {
        let mut subject_key_id = None;
        let mut authority_key_id = None;
        for ext in x509.extensions() {
            match ext.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(id) => subject_key_id = Some(id.0),
                ParsedExtension::AuthorityKeyIdentifier(aki) => {
                    authority_key_id = aki.key_identifier.as_ref().map(|id| id.0);
                }
                _ => {}
            }
        }
        let mut node = Node {
            index,
            der,
            subject: x509.subject().as_raw(),
            issuer: x509.issuer().as_raw(),
            subject_key_id,
            authority_key_id,
            subject_text: x509.subject().to_string(),
            issuer_text: x509.issuer().to_string(),
            self_signed: false,
        };
        node.self_signed = issues(&node, &node);
        node
    }
}

/// Whether `issuer` issued `cert` by name and key identifier.
fn issues(issuer: &Node<'_>, cert: &Node<'_>) -> bool {
    issuer.subject == cert.issuer
        && match (issuer.subject_key_id, cert.authority_key_id) {
            (Some(ski), Some(aki)) => ski == aki,
            _ => true,
        }
}

#[cfg(test)]
mod tests {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyIdMethod, KeyPair};

    use super::*;

    /// A CA that can issue certificates, plus its certificate (DER).
    struct Ca {
        der: Vec<u8>,
        issuer: Issuer<'static, KeyPair>,
    }

    fn ca_params(name: &str) -> CertificateParams {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.use_authority_key_identifier_extension = true;
        params
    }

    fn copy(key: &KeyPair) -> KeyPair {
        KeyPair::try_from(key.serialize_der()).unwrap()
    }

    fn root(name: &str) -> Ca {
        root_with_key(name, KeyPair::generate().unwrap())
    }

    fn root_with_key(name: &str, key: KeyPair) -> Ca {
        let params = ca_params(name);
        let der = params.self_signed(&key).unwrap().der().to_vec();
        Ca { der, issuer: Issuer::new(params, key) }
    }

    fn ca(name: &str, by: &Ca) -> Ca {
        ca_with_key(name, KeyPair::generate().unwrap(), by)
    }

    fn ca_with_key(name: &str, key: KeyPair, by: &Ca) -> Ca {
        let params = ca_params(name);
        let der = params.signed_by(&key, &by.issuer).unwrap().der().to_vec();
        Ca { der, issuer: Issuer::new(params, key) }
    }

    fn leaf(by: &Ca) -> Vec<u8> {
        let mut params = CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, "example.com");
        params.use_authority_key_identifier_extension = true;
        params.signed_by(&KeyPair::generate().unwrap(), &by.issuer).unwrap().der().to_vec()
    }

    fn self_signed_leaf() -> Vec<u8> {
        let mut params = CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, "example.com");
        params.self_signed(&KeyPair::generate().unwrap()).unwrap().der().to_vec()
    }

    /// Root, intermediate issued by it, leaf issued by the intermediate.
    fn pki() -> (Ca, Ca, Vec<u8>) {
        let root = root("Test Root");
        let intermediate = ca("Test Intermediate", &root);
        let leaf = leaf(&intermediate);
        (root, intermediate, leaf)
    }

    fn summary(findings: &[Finding]) -> Vec<(&str, Severity)> {
        findings.iter().map(|f| (f.id.as_str(), f.severity)).collect()
    }

    fn self_signed(der: &[u8]) -> bool {
        is_self_signed(&X509Certificate::from_der(der).unwrap().1)
    }

    #[test]
    fn self_signed_needs_equal_names_and_matching_key_identifiers() {
        let (root, intermediate, leaf) = pki();
        assert!(self_signed(&root.der));
        assert!(self_signed(&self_signed_leaf()));
        assert!(!self_signed(&intermediate.der));
        assert!(!self_signed(&leaf));
        // Same name, but issued by another key of that name (re-keyed CA): AKI ≠ SKI.
        let rekeyed = ca("Test Root", &root);
        assert!(!self_signed(&rekeyed.der));
        // Same name and no key identifiers to tell them apart: counts as self-signed.
        let mut params = ca_params("Test Root");
        params.use_authority_key_identifier_extension = false;
        params.key_identifier_method = KeyIdMethod::PreSpecified(Vec::new());
        let no_aki = params.signed_by(&KeyPair::generate().unwrap(), &root.issuer).unwrap();
        assert!(self_signed(no_aki.der()));
    }

    #[test]
    fn ordered_chains_have_no_findings() {
        let (root, intermediate, leaf) = pki();
        assert_eq!(check_structure(&[&leaf, &intermediate.der]), []);
        let second = ca("Second Intermediate", &root);
        let third = ca("Third Intermediate", &second);
        let deep_leaf = super::tests::leaf(&third);
        assert_eq!(check_structure(&[&deep_leaf, &third.der, &second.der]), []);
        // Missing intermediates are not judged here (needs the trust anchors).
        assert_eq!(check_structure(&[&leaf]), []);
        assert_eq!(check_structure::<&[u8]>(&[]), []);
    }

    #[test]
    fn self_signed_leaf_is_critical() {
        let findings = check_structure(&[self_signed_leaf()]);
        assert_eq!(summary(&findings), [("cert.self_signed", Severity::Crit)]);
        assert_eq!(findings[0].title, "Leaf certificate is self-signed");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some("Subject: CN=example.com; clients only accept it if it is installed as a trust anchor")
        );
    }

    #[test]
    fn sent_root_is_info() {
        let (root, intermediate, leaf) = pki();
        let findings = check_structure(&[&leaf, &intermediate.der, &root.der]);
        assert_eq!(summary(&findings), [("cert.root_sent", Severity::Info)]);
        assert_eq!(findings[0].title, "Root certificate #2 is sent");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some(
                "Subject: CN=Test Root; clients use the root from their own trust store, \
                 sending it only enlarges the handshake"
            )
        );
    }

    #[test]
    fn wrong_order_warns() {
        let (root, intermediate, leaf) = pki();
        let findings = check_structure(&[&leaf, &root.der, &intermediate.der]);
        assert_eq!(
            summary(&findings),
            [("cert.chain_order", Severity::Warn), ("cert.root_sent", Severity::Info)]
        );
        assert_eq!(findings[0].title, "Certificate chain is not in order");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some(
                "Sent: #0 CN=example.com, #1 CN=Test Root, #2 CN=Test Intermediate; each certificate \
                 must be followed by its issuer (TLS 1.2), some clients cannot build the chain otherwise"
            )
        );
        assert_eq!(findings[1].title, "Root certificate #1 is sent");
    }

    #[test]
    fn unrelated_certificate_warns() {
        let (_, intermediate, leaf) = pki();
        let other_root = root("Other Root");
        let other = ca("Other Intermediate", &other_root);
        let findings = check_structure(&[&leaf, &intermediate.der, &other.der]);
        assert_eq!(summary(&findings), [("cert.chain_extra", Severity::Warn)]);
        assert_eq!(findings[0].title, "Certificate #2 is not part of the chain");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some(
                "Subject: CN=Other Intermediate, issuer: CN=Other Root; it issues neither the leaf nor \
                 any other certificate of the chain"
            )
        );
        // An unrelated root is extra, not a sent root.
        let findings = check_structure(&[&leaf, &intermediate.der, &other_root.der]);
        assert_eq!(summary(&findings), [("cert.chain_extra", Severity::Warn)]);
    }

    #[test]
    fn same_name_with_another_key_is_not_the_issuer() {
        let (root, intermediate, leaf) = pki();
        let impostor = ca("Test Intermediate", &root);
        let findings = check_structure(&[&leaf, &impostor.der]);
        assert_eq!(summary(&findings), [("cert.chain_extra", Severity::Warn)]);
        assert_eq!(check_structure(&[&leaf, &impostor.der, &intermediate.der]).len(), 1);
    }

    #[test]
    fn cross_signed_alternative_is_part_of_the_chain() {
        let root_key = KeyPair::generate().unwrap();
        let old_root = root("Old Root");
        let cross = ca_with_key("Test Root", copy(&root_key), &old_root);
        let root = root_with_key("Test Root", root_key);
        let intermediate = ca("Test Intermediate", &root);
        let leaf = leaf(&intermediate);
        assert_eq!(check_structure(&[&leaf, &intermediate.der, &cross.der]), []);
        let findings = check_structure(&[&leaf, &intermediate.der, &root.der, &cross.der]);
        assert_eq!(summary(&findings), [("cert.root_sent", Severity::Info)]);
    }

    #[test]
    fn duplicates_are_info() {
        let (_, intermediate, leaf) = pki();
        let findings = check_structure(&[&leaf, &intermediate.der, &intermediate.der]);
        assert_eq!(summary(&findings), [("cert.chain_duplicate", Severity::Info)]);
        assert_eq!(findings[0].title, "Certificate #2 is sent twice (same as #1)");
        assert_eq!(findings[0].detail.as_deref(), Some("Subject: CN=Test Intermediate"));
        let findings = check_structure(&[&leaf, &leaf]);
        assert_eq!(summary(&findings), [("cert.chain_duplicate", Severity::Info)]);
    }

    #[test]
    fn self_signed_leaf_makes_every_other_certificate_extra() {
        let (_, intermediate, _) = pki();
        let findings = check_structure(&[self_signed_leaf(), intermediate.der]);
        assert_eq!(
            summary(&findings),
            [("cert.self_signed", Severity::Crit), ("cert.chain_extra", Severity::Warn)]
        );
    }

    #[test]
    fn unparseable_entries_are_skipped() {
        let (_, intermediate, leaf) = pki();
        let garbage = b"garbage".to_vec();
        assert_eq!(check_structure(&[&leaf, &garbage, &intermediate.der]), []);
        // Without a leaf there is nothing to judge the structure against.
        assert_eq!(check_structure(&[&garbage, &intermediate.der]), []);
    }

    fn top_subject(chain: &[&[u8]]) -> Option<(String, String, bool)> {
        chain_top(chain).map(|top| (top.subject, top.issuer, top.self_signed))
    }

    #[test]
    fn chain_top_follows_issuer_links_from_the_leaf() {
        let other = root("Other Root");
        let (root, intermediate, leaf) = pki();
        let top = |s: &str, i: &str, ss: bool| Some((s.to_owned(), i.to_owned(), ss));

        assert_eq!(top_subject(&[&leaf]), top("CN=example.com", "CN=Test Intermediate", false));
        assert_eq!(
            top_subject(&[&leaf, &intermediate.der]),
            top("CN=Test Intermediate", "CN=Test Root", false)
        );
        // Order and unrelated certificates do not matter.
        assert_eq!(
            top_subject(&[&leaf, &other.der, &root.der, &intermediate.der]),
            top("CN=Test Root", "CN=Test Root", true)
        );
        assert_eq!(top_subject(&[&self_signed_leaf()]), top("CN=example.com", "CN=example.com", true));
        assert_eq!(top_subject(&[b"junk".as_slice(), &intermediate.der]), None);
        assert_eq!(top_subject(&[]), None);
    }

    #[test]
    fn chain_top_issuer_is_the_raw_der_name() {
        let (_, intermediate, leaf) = pki();
        let top = chain_top(&[&leaf, &intermediate.der]).unwrap();
        let (_, x509) = X509Certificate::from_der(&intermediate.der).unwrap();
        assert_eq!(top.issuer_der, x509.issuer().as_raw());
    }

    #[test]
    fn chain_top_stops_at_issuer_cycles() {
        // Two CAs with the same key issuing each other (cross-signs) must not loop forever.
        let key = KeyPair::generate().unwrap();
        let a = root_with_key("A", copy(&key));
        let b = ca_with_key("B", KeyPair::generate().unwrap(), &a);
        let a_by_b = ca_with_key("A", key, &b);
        let leaf = leaf(&a);
        let top = chain_top(&[&leaf, &a_by_b.der, &b.der]).unwrap();
        assert!(["CN=A", "CN=B"].contains(&top.subject.as_str()), "{}", top.subject);
    }
}
