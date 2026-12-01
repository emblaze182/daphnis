//! Certificates for tests and measurements: one issuer,
//! and leaf certificates it signs directly, with ECDSA P-256
//! keys. Not for production: the issuer's key and every device's key are
//! made here and kept in memory.

use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, SanType,
};

pub type PkiError = rcgen::Error;

/// An issuer that signs leaf certificates.
pub struct Issuer {
    certificate: Certificate,
    key: KeyPair,
}

/// A leaf certificate and its private key.
pub struct Leaf {
    pub certificate: CertificateDer<'static>,
    pub key: Vec<u8>,
}

impl Leaf {
    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()))
    }
}

impl Issuer {
    pub fn new(name: &str) -> Result<Issuer, PkiError> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.distinguished_name.push(DnType::CommonName, name);
        let certificate = params.self_signed(&key)?;
        Ok(Issuer { certificate, key })
    }

    /// The issuer's certificate, which the other side trusts.
    pub fn certificate(&self) -> CertificateDer<'static> {
        self.certificate.der().clone()
    }

    /// A certificate a server shows, valid for `host`.
    pub fn server(&self, host: &str) -> Result<Leaf, PkiError> {
        self.leaf(
            host,
            vec![host.to_string()],
            vec![ExtendedKeyUsagePurpose::ServerAuth],
            None,
        )
    }

    /// A certificate a client shows, named `name`: for a device, its name
    /// on the tree, such as `xx/acme/site7/4711`.
    pub fn client(&self, name: &str) -> Result<Leaf, PkiError> {
        self.leaf(
            name,
            Vec::new(),
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            None,
        )
    }

    /// A client certificate as `client` makes, valid until `not_after`, to
    /// the second: for tests of expiry.
    pub fn client_until(
        &self,
        name: &str,
        not_after: std::time::SystemTime,
    ) -> Result<Leaf, PkiError> {
        self.leaf(
            name,
            Vec::new(),
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            Some(not_after),
        )
    }

    /// A server's certificate with its role and name, valid for
    /// `host` when it serves and shown when it connects out.
    pub fn server_role(
        &self,
        role: crate::ServerRole,
        name: &str,
        host: &str,
    ) -> Result<Leaf, PkiError> {
        self.leaf(
            &crate::server_name(role, name),
            vec![host.to_string()],
            vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
            None,
        )
    }

    /// A server's certificate as `server_role` makes, valid until
    /// `not_after`, to the second: for tests of expiry and renewal.
    pub fn server_role_until(
        &self,
        role: crate::ServerRole,
        name: &str,
        host: &str,
        not_after: std::time::SystemTime,
    ) -> Result<Leaf, PkiError> {
        self.leaf(
            &crate::server_name(role, name),
            vec![host.to_string()],
            vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
            Some(not_after),
        )
    }

    /// A relay's certificate with what it may serve: name patterns
    /// in `serves`, relays below it in `relays`, each a URI among its
    /// alternative names.
    pub fn relay_serving(
        &self,
        name: &str,
        host: &str,
        serves: &[&str],
        relays: &[&str],
    ) -> Result<Leaf, PkiError> {
        self.relay_serving_until(name, host, serves, relays, None)
    }

    /// A relay's certificate as `relay_serving` makes, valid until
    /// `not_after` if given: for tests of renewal.
    pub fn relay_serving_until(
        &self,
        name: &str,
        host: &str,
        serves: &[&str],
        relays: &[&str],
        not_after: Option<std::time::SystemTime>,
    ) -> Result<Leaf, PkiError> {
        let owned = |patterns: &[&str]| patterns.iter().map(|text| text.to_string()).collect();
        let scope = crate::Scope {
            serves: owned(serves),
            hears: Vec::new(),
            relays: owned(relays),
        };
        self.relay_scoped(name, host, &scope, not_after)
    }

    /// A relay's certificate with all its lists, valid until
    /// `not_after` if given.
    pub fn relay_scoped(
        &self,
        name: &str,
        host: &str,
        scope: &crate::Scope,
        not_after: Option<std::time::SystemTime>,
    ) -> Result<Leaf, PkiError> {
        let listed = |prefix: String, patterns: &[String]| -> Vec<String> {
            patterns
                .iter()
                .map(|pattern| format!("{prefix}{pattern}"))
                .collect()
        };
        let mut uris = listed(crate::serves_prefix(), &scope.serves);
        uris.extend(listed(crate::hears_prefix(), &scope.hears));
        uris.extend(listed(crate::relays_prefix(), &scope.relays));
        self.leaf_with(
            &crate::server_name(crate::ServerRole::Relay, name),
            vec![host.to_string()],
            uris,
            vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
            not_after,
        )
    }

    fn leaf(
        &self,
        name: &str,
        hosts: Vec<String>,
        usages: Vec<ExtendedKeyUsagePurpose>,
        not_after: Option<std::time::SystemTime>,
    ) -> Result<Leaf, PkiError> {
        self.leaf_with(name, hosts, Vec::new(), usages, not_after)
    }

    fn leaf_with(
        &self,
        name: &str,
        hosts: Vec<String>,
        uris: Vec<String>,
        usages: Vec<ExtendedKeyUsagePurpose>,
        not_after: Option<std::time::SystemTime>,
    ) -> Result<Leaf, PkiError> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(hosts)?;
        for uri in uris {
            params
                .subject_alt_names
                .push(SanType::URI(uri.as_str().try_into()?));
        }
        params.distinguished_name.push(DnType::CommonName, name);
        params.extended_key_usages = usages;
        if let Some(not_after) = not_after {
            params.not_after = time::OffsetDateTime::from(not_after);
        }
        let certificate = params.signed_by(&key, &self.certificate, &self.key)?;
        Ok(Leaf {
            certificate: certificate.der().clone(),
            key: key.serialize_der(),
        })
    }
}
