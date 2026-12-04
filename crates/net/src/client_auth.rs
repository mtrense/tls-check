//! Client certificates for mutual TLS (`--client-cert` / `--client-key`) and what the server asked for.

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;

/// A client certificate chain (leaf first) with its private key, ready to authenticate with.
#[derive(Clone)]
pub struct ClientIdentity(Arc<CertifiedKey>);

impl ClientIdentity {
    /// Chain and key from DER.
    ///
    /// # Errors
    ///
    /// [`ClientIdentityError::NoCertificates`] for an empty chain, [`ClientIdentityError::Key`] if the key
    /// type is not supported, [`ClientIdentityError::Mismatch`] if the key does not belong to the leaf.
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        files: &ClientCertFiles,
    ) -> Result<ClientIdentity, ClientIdentityError> {
        if chain.is_empty() {
            return Err(ClientIdentityError::NoCertificates { path: files.cert.clone() });
        }
        let provider = aws_lc_rs::default_provider();
        let key = provider
            .key_provider
            .load_private_key(key)
            .map_err(|e| ClientIdentityError::Key { path: files.key.clone(), reason: e.to_string() })?;
        let certified = CertifiedKey::new(chain, key);
        match certified.keys_match() {
            Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {}
            Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch)) => {
                return Err(ClientIdentityError::Mismatch(files.clone()));
            }
            Err(e) => {
                return Err(ClientIdentityError::CertFile {
                    path: files.cert.clone(),
                    reason: e.to_string(),
                });
            }
        }
        Ok(ClientIdentity(Arc::new(certified)))
    }

    /// Loads the PEM certificate chain (leaf first) and the PEM private key (PKCS#8, PKCS#1 or SEC1).
    ///
    /// # Errors
    ///
    /// [`ClientIdentityError`] if a file cannot be read or parsed, holds nothing usable, or the key does not
    /// belong to the leaf.
    pub fn from_pem_files(files: &ClientCertFiles) -> Result<ClientIdentity, ClientIdentityError> {
        let cert_error = |reason: String| ClientIdentityError::CertFile { path: files.cert.clone(), reason };
        let chain = CertificateDer::pem_file_iter(&files.cert)
            .map_err(|e| cert_error(pem_reason(&e)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| cert_error(pem_reason(&e)))?;
        if chain.is_empty() {
            return Err(ClientIdentityError::NoCertificates { path: files.cert.clone() });
        }
        let key = PrivateKeyDer::from_pem_file(&files.key)
            .map_err(|e| ClientIdentityError::KeyFile { path: files.key.clone(), reason: pem_reason(&e) })?;
        ClientIdentity::new(chain, key, files)
    }

    /// The certificates sent, leaf first.
    pub fn chain(&self) -> &[CertificateDer<'static>] {
        &self.0.cert
    }
}

fn pem_reason(error: &rustls::pki_types::pem::Error) -> String {
    match error {
        rustls::pki_types::pem::Error::Io(e) => e.to_string(),
        rustls::pki_types::pem::Error::NoItemsFound => "no PEM block of the expected type found".to_owned(),
        other => format!("invalid PEM ({other:?})"),
    }
}

impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientIdentity").field("chain_len", &self.0.cert.len()).finish_non_exhaustive()
    }
}

/// Identities are equal when they present the same chain (keys are not comparable).
impl PartialEq for ClientIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.0.cert == other.0.cert
    }
}

impl Eq for ClientIdentity {}

/// `--client-cert` and `--client-key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertFiles {
    /// PEM certificate chain, leaf first.
    pub cert: PathBuf,
    /// PEM private key of the leaf.
    pub key: PathBuf,
}

/// `--client-cert` / `--client-key` cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientIdentityError {
    /// The certificate file could not be read or is no valid PEM.
    CertFile { path: PathBuf, reason: String },
    /// The certificate file contains no certificate.
    NoCertificates { path: PathBuf },
    /// The key file could not be read, is no valid PEM or holds no private key.
    KeyFile { path: PathBuf, reason: String },
    /// The key is not supported (e.g. unknown algorithm or malformed).
    Key { path: PathBuf, reason: String },
    /// The key does not belong to the certificate.
    Mismatch(ClientCertFiles),
}

impl fmt::Display for ClientIdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientIdentityError::CertFile { path, reason } => {
                write!(f, "--client-cert {}: {reason}", path.display())
            }
            ClientIdentityError::NoCertificates { path } => {
                write!(f, "--client-cert {}: no certificates found", path.display())
            }
            ClientIdentityError::KeyFile { path, reason } => {
                write!(f, "--client-key {}: {reason}", path.display())
            }
            ClientIdentityError::Key { path, reason } => {
                write!(f, "--client-key {}: unusable private key ({reason})", path.display())
            }
            ClientIdentityError::Mismatch(files) => write!(
                f,
                "--client-key {} does not belong to the certificate in --client-cert {}",
                files.key.display(),
                files.cert.display()
            ),
        }
    }
}

impl std::error::Error for ClientIdentityError {}

/// The server's request for a client certificate (`CertificateRequest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAuthRequest {
    /// Distinguished names of the CAs the server accepts (`certificate_authorities`), DER-encoded as
    /// sent (unvalidated); empty if the server named none.
    pub acceptable_cas: Vec<Vec<u8>>,
    /// Whether a certificate was sent: a client identity was given and its key can produce one of the
    /// signature schemes the server accepts.
    pub sent: bool,
}

/// Records the server's `CertificateRequest` and answers it with the configured identity, if any.
#[derive(Debug)]
pub(crate) struct CaptureClientAuth {
    identity: Option<Arc<CertifiedKey>>,
    request: Mutex<Option<ClientAuthRequest>>,
}

impl CaptureClientAuth {
    pub(crate) fn new(identity: Option<&ClientIdentity>) -> Self {
        CaptureClientAuth { identity: identity.map(|i| Arc::clone(&i.0)), request: Mutex::new(None) }
    }

    /// `None` if the server did not request a client certificate.
    pub(crate) fn request(&self) -> Option<ClientAuthRequest> {
        self.request.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl ResolvesClientCert for CaptureClientAuth {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        // rustls sends an empty certificate unless the key supports one of `sigschemes`.
        let sent = self.identity.as_ref().is_some_and(|id| id.key.choose_scheme(sigschemes).is_some());
        *self.request.lock().unwrap_or_else(PoisonError::into_inner) = Some(ClientAuthRequest {
            acceptable_cas: root_hint_subjects.iter().map(|dn| dn.to_vec()).collect(),
            sent,
        });
        self.identity.clone()
    }

    fn has_certs(&self) -> bool {
        self.identity.is_some()
    }
}

#[cfg(test)]
mod tests {
    use tls_check_testkit as testkit;

    use super::*;
    use std::path::Path;

    fn files(cert: &Path, key: &Path) -> ClientCertFiles {
        ClientCertFiles { cert: cert.to_owned(), key: key.to_owned() }
    }

    fn write_identity(prefix: &str, identity: &testkit::Identity) -> ClientCertFiles {
        let chain: String = identity.chain.iter().map(|c| testkit::pem(c)).collect();
        files(
            &testkit::temp_file(&format!("{prefix}.crt"), chain.as_bytes()),
            &testkit::temp_file(&format!("{prefix}.key"), testkit::key_pem(identity).as_bytes()),
        )
    }

    #[test]
    fn loads_chain_and_key_from_pem_files() {
        let identity = testkit::with_intermediate(&["client.example"]);
        let loaded = ClientIdentity::from_pem_files(&write_identity("client-ok", &identity)).unwrap();
        assert_eq!(loaded.chain(), identity.chain);
        assert!(format!("{loaded:?}").contains("chain_len: 2"));
    }

    #[test]
    fn missing_files() {
        let identity = testkit::self_signed(&["client.example"]);
        let good = write_identity("client-missing", &identity);
        let err =
            ClientIdentity::from_pem_files(&files(Path::new("/nonexistent/c.pem"), &good.key)).unwrap_err();
        assert!(matches!(err, ClientIdentityError::CertFile { .. }), "{err:?}");
        assert!(err.to_string().starts_with("--client-cert /nonexistent/c.pem: "), "{err}");
        let err =
            ClientIdentity::from_pem_files(&files(&good.cert, Path::new("/nonexistent/k.pem"))).unwrap_err();
        assert!(err.to_string().starts_with("--client-key /nonexistent/k.pem: "), "{err}");
    }

    #[test]
    fn files_without_the_expected_pem_blocks() {
        let identity = testkit::self_signed(&["client.example"]);
        let good = write_identity("client-empty", &identity);
        let empty = testkit::temp_file("client-empty.txt", b"nothing here\n");
        let err = ClientIdentity::from_pem_files(&files(&empty, &good.key)).unwrap_err();
        assert_eq!(err, ClientIdentityError::NoCertificates { path: empty.clone() });
        assert_eq!(err.to_string(), format!("--client-cert {}: no certificates found", empty.display()));
        // A certificate where the key should be.
        let err = ClientIdentity::from_pem_files(&files(&good.cert, &good.cert)).unwrap_err();
        assert!(matches!(err, ClientIdentityError::KeyFile { .. }), "{err:?}");
        assert!(err.to_string().contains("no PEM block of the expected type found"), "{err}");
    }

    #[test]
    fn key_of_another_certificate_is_rejected() {
        let a = write_identity("client-a", &testkit::self_signed(&["a.example"]));
        let b = write_identity("client-b", &testkit::self_signed(&["b.example"]));
        let mixed = files(&a.cert, &b.key);
        let err = ClientIdentity::from_pem_files(&mixed).unwrap_err();
        assert_eq!(err, ClientIdentityError::Mismatch(mixed.clone()));
        assert_eq!(
            err.to_string(),
            format!(
                "--client-key {} does not belong to the certificate in --client-cert {}",
                b.key.display(),
                a.cert.display()
            )
        );
    }

    #[test]
    fn unsupported_key_is_rejected() {
        let identity = testkit::self_signed(&["client.example"]);
        let f = files(Path::new("c.pem"), Path::new("k.pem"));
        let garbage = PrivateKeyDer::Pkcs8(vec![0x30, 0x03, 0x02, 0x01, 0x00].into());
        let err = ClientIdentity::new(identity.chain.clone(), garbage, &f).unwrap_err();
        assert!(matches!(err, ClientIdentityError::Key { .. }), "{err:?}");
        assert!(err.to_string().starts_with("--client-key k.pem: unusable private key ("), "{err}");
        let err = ClientIdentity::new(Vec::new(), identity.key, &f).unwrap_err();
        assert_eq!(err, ClientIdentityError::NoCertificates { path: "c.pem".into() });
    }

    #[test]
    fn identities_compare_by_chain() {
        let identity = testkit::self_signed(&["client.example"]);
        let f = files(Path::new("c.pem"), Path::new("k.pem"));
        let a = ClientIdentity::new(identity.chain.clone(), identity.key.clone_key(), &f).unwrap();
        let b = ClientIdentity::new(identity.chain.clone(), identity.key.clone_key(), &f).unwrap();
        assert_eq!(a, b);
        let other = testkit::self_signed(&["other.example"]);
        assert_ne!(a, ClientIdentity::new(other.chain, other.key, &f).unwrap());
    }
}
