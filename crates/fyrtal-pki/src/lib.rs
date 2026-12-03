//! Fyrtal identities.
//!
//! Every project has its own certificate authority. A certificate from another
//! project does not chain to it, so isolation between projects needs no rules:
//! the TLS handshake fails.
//!
//! Inside a project, every service has a certificate carrying its identity as a
//! DNS name:
//!
//! ```text
//! <service>.<environment>.<project id>.fyrtal.internal
//! ```
//!
//! The part after the service is the identity's *scope*. Two services may talk
//! only when their scopes are equal. Since one CA covers all environments of a
//! project, the scope is what keeps a preview pod away from production.

pub mod tls;

use std::time::Duration;

use anyhow::{bail, Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384,
};
use time::OffsetDateTime;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

pub const DOMAIN: &str = "fyrtal.internal";

/// How long a project CA is valid.
const CA_VALIDITY: Duration = Duration::from_secs(10 * 365 * 24 * 3600);
/// Certificates are dated slightly in the past, so a small clock difference
/// between machines does not make a fresh certificate "not yet valid".
const BACKDATE: Duration = Duration::from_secs(5 * 60);

/// A project's certificate authority. The key signs; it never encrypts anything.
#[derive(Clone)]
pub struct Ca {
    pub cert_pem: String,
    pub key_pem: String,
}

/// A service certificate with its private key.
pub struct Leaf {
    pub cert_pem: String,
    pub key_pem: String,
    /// Unix time after which the certificate is no longer accepted.
    pub not_after: i64,
}

/// The identity of a service, as it appears in its certificate.
pub fn service_identity(project_id: &str, environment: &str, service: &str) -> String {
    format!("{service}.{environment}.{project_id}.{DOMAIN}")
}

/// Everything after the service label: `<environment>.<project id>.fyrtal.internal`.
pub fn scope_of(identity: &str) -> Option<&str> {
    let (service, scope) = identity.split_once('.')?;
    let prefix = scope.strip_suffix(DOMAIN)?.strip_suffix('.')?;
    (!service.is_empty() && !prefix.is_empty()).then_some(scope)
}

/// Whether a peer presenting `peer` may talk to a service whose identity is `own`.
pub fn same_scope(own: &str, peer: &str) -> bool {
    match (scope_of(own), scope_of(peer)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn name(common_name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "Fyrtal");
    dn.push(DnType::CommonName, common_name);
    dn
}

/// Generates an internal Fyrtal signing key using ECDSA P-384 / SHA-384
/// (192-bit classical security, aligned with CNSA SHA-384 hash floors).
fn generate_internal_key() -> Result<KeyPair> {
    KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).context("generating ECDSA P-384 key")
}

/// Creates a certificate authority. `label` only appears in its name, for people:
/// `project <id>` for a project, `platform` for the control plane's own.
pub fn create_ca(label: &str) -> Result<Ca> {
    let key = generate_internal_key().context("generating the CA key")?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name = name(label);
    // Path length 0: this CA signs service certificates, never another CA.
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - BACKDATE;
    params.not_after = now + CA_VALIDITY;
    let cert = params.self_signed(&key).context("signing the CA certificate")?;
    Ok(Ca {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

/// Scope of host identities: `<host id>.hosts.fyrtal.internal`.
pub const HOSTS_SCOPE: &str = "hosts.fyrtal.internal";

/// The identity of a host's agent towards the control plane.
pub fn host_identity(host_id: &str) -> String {
    format!("{host_id}.{HOSTS_SCOPE}")
}

/// The host id inside a host identity, if it is one.
pub fn host_id_of(identity: &str) -> Option<&str> {
    let id = identity.strip_suffix(HOSTS_SCOPE)?.strip_suffix('.')?;
    (!id.is_empty() && !id.contains('.')).then_some(id)
}

/// A certificate without its key: the key never left the machine that asked.
pub struct Signed {
    pub cert_pem: String,
    pub not_after: i64,
}

/// A fresh private key and the request to have its public half certified.
pub struct KeyAndCsr {
    pub key_pem: String,
    pub csr_pem: String,
}

/// Generates a key that stays here and a signing request that can travel.
pub fn new_key_and_csr() -> Result<KeyAndCsr> {
    let key = generate_internal_key().context("generating a key")?;
    // The request carries no names: the signer decides the identity.
    let csr = CertificateParams::new(Vec::<String>::new())?
        .serialize_request(&key)
        .context("building the signing request")?;
    Ok(KeyAndCsr {
        key_pem: key.serialize_pem(),
        csr_pem: csr.pem().context("encoding the signing request")?,
    })
}

/// Rebuilds the issuer from the stored certificate: same name, same key, so
/// certificates signed with it chain to the stored one.
fn load_issuer(ca: &Ca) -> Result<(rcgen::Certificate, KeyPair)> {
    let key = KeyPair::from_pem(&ca.key_pem).context("reading the CA key")?;
    let cert = CertificateParams::from_ca_cert_pem(&ca.cert_pem)
        .context("reading the CA certificate")?
        .self_signed(&key)
        .context("loading the CA")?;
    Ok((cert, key))
}

/// Parameters of an end-entity certificate for `names`, usable to accept and to open connections.
fn leaf_params(names: Vec<String>, common_name: &str, valid_for: Duration) -> Result<(CertificateParams, i64)> {
    let mut params = CertificateParams::new(names)?;
    params.distinguished_name = name(common_name);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.use_authority_key_identifier_extension = true;
    let now = OffsetDateTime::now_utc();
    params.not_before = now - BACKDATE;
    params.not_after = now + valid_for;
    let not_after = params.not_after.unix_timestamp();
    Ok((params, not_after))
}

fn first_label(identity: &str) -> &str {
    identity.split('.').next().unwrap_or(identity)
}

fn require_internal(identity: &str) -> Result<()> {
    if scope_of(identity).is_none() {
        bail!("{identity:?} is not an identity in {DOMAIN}");
    }
    Ok(())
}

/// Issues a certificate for `identity` together with a new key.
/// Used where the key is needed at the place of issue; otherwise prefer [`sign_csr`].
pub fn issue_leaf(ca: &Ca, identity: &str, valid_for: Duration) -> Result<Leaf> {
    require_internal(identity)?;
    let (issuer, ca_key) = load_issuer(ca)?;
    let key = generate_internal_key().context("generating the key")?;
    let (params, not_after) = leaf_params(vec![identity.to_string()], first_label(identity), valid_for)?;
    let cert = params.signed_by(&key, &issuer, &ca_key).context("signing the certificate")?;
    Ok(Leaf {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        not_after,
    })
}

/// Certifies the public key in a signing request as `identity`.
///
/// Only the key is taken from the request. Whatever names it asks for are
/// ignored: the caller decides the identity, the requester cannot.
pub fn sign_csr(ca: &Ca, identity: &str, csr_pem: &str, valid_for: Duration) -> Result<Signed> {
    require_internal(identity)?;
    verify_csr(csr_pem)?;
    let (issuer, ca_key) = load_issuer(ca)?;
    let mut request = rcgen::CertificateSigningRequestParams::from_pem(csr_pem)
        .map_err(|e| anyhow::anyhow!("unreadable signing request: {e}"))?;
    let (params, not_after) = leaf_params(vec![identity.to_string()], first_label(identity), valid_for)?;
    request.params = params;
    let cert = request.signed_by(&issuer, &ca_key).context("signing the certificate")?;
    Ok(Signed {
        cert_pem: cert.pem(),
        not_after,
    })
}

/// Checks that the request is signed by the key it asks to certify.
fn verify_csr(csr_pem: &str) -> Result<()> {
    use x509_parser::certification_request::X509CertificationRequest;
    let (_, pem) = x509_parser::pem::parse_x509_pem(csr_pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("unreadable signing request: {e}"))?;
    let (_, csr) = X509CertificationRequest::from_der(&pem.contents)
        .map_err(|e| anyhow::anyhow!("unreadable signing request: {e}"))?;
    csr.verify_signature()
        .map_err(|_| anyhow::anyhow!("the signing request is not signed by its own key"))
}

/// Issues the certificate a server presents under ordinary names or addresses,
/// such as the control plane's listener for agents.
pub fn issue_server(ca: &Ca, names: &[String], valid_for: Duration) -> Result<Leaf> {
    if names.is_empty() {
        bail!("a server certificate needs at least one name");
    }
    let (issuer, ca_key) = load_issuer(ca)?;
    let key = generate_internal_key().context("generating the key")?;
    let (params, not_after) = leaf_params(names.to_vec(), &names[0], valid_for)?;
    let cert = params.signed_by(&key, &issuer, &ca_key).context("signing the certificate")?;
    Ok(Leaf {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        not_after,
    })
}

/// A fresh key and a signing request that names `hostnames`, for a public
/// certificate authority. Returns the key as PEM and the request as DER.
pub fn new_key_and_public_csr(hostnames: &[String]) -> Result<(String, Vec<u8>)> {
    if hostnames.is_empty() {
        bail!("a public certificate needs at least one hostname");
    }
    let key = KeyPair::generate().context("generating a key")?;
    let mut params = CertificateParams::new(hostnames.to_vec())?;
    params.distinguished_name = name(&hostnames[0]);
    let csr = params.serialize_request(&key).context("building the signing request")?;
    Ok((key.serialize_pem(), csr.der().to_vec()))
}

/// Unix time after which the first certificate in `cert_pem` is no longer accepted.
pub fn not_after(cert_pem: &str) -> Result<i64> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("unreadable certificate: {e}"))?;
    let (_, cert) = X509Certificate::from_der(&pem.contents).map_err(|e| anyhow::anyhow!("unreadable certificate: {e}"))?;
    Ok(cert.validity().not_after.timestamp())
}

/// The DNS names in the first certificate of `cert_pem`.
pub fn leaf_dns_names(cert_pem: &str) -> Result<Vec<String>> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("unreadable certificate: {e}"))?;
    dns_names(&pem.contents)
}

/// The DNS names in a certificate, from its DER encoding.
pub fn dns_names(cert_der: &[u8]) -> Result<Vec<String>> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| anyhow::anyhow!("not a certificate: {e}"))?;
    let Some(san) = cert
        .subject_alternative_name()
        .map_err(|e| anyhow::anyhow!("unreadable subject alternative name: {e}"))?
    else {
        return Ok(Vec::new());
    };
    Ok(san
        .value
        .general_names
        .iter()
        .filter_map(|n| match n {
            GeneralName::DNSName(name) => Some(name.to_string()),
            _ => None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_public_request_names_its_hostnames_and_expiry_is_read_back() {
        let (key, csr) = new_key_and_public_csr(&["shop.example.com".to_string()]).unwrap();
        assert!(key.contains("PRIVATE KEY"));
        use x509_parser::certification_request::X509CertificationRequest;
        let (_, parsed) = X509CertificationRequest::from_der(&csr).unwrap();
        parsed.verify_signature().unwrap();
        assert!(new_key_and_public_csr(&[]).is_err());

        let ca = create_ca("test").unwrap();
        let leaf = issue_server(&ca, &["shop.example.com".to_string()], Duration::from_secs(3600)).unwrap();
        assert_eq!(not_after(&leaf.cert_pem).unwrap(), leaf.not_after);
    }

    fn der(pem: &str) -> Vec<u8> {
        x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap().1.contents
    }

    #[test]
    fn identity_and_scope() {
        let id = service_identity("0123abcd", "production", "api");
        assert_eq!(id, "api.production.0123abcd.fyrtal.internal");
        assert_eq!(scope_of(&id), Some("production.0123abcd.fyrtal.internal"));
        assert_eq!(scope_of("api.production.0123abcd.example.com"), None);
        assert_eq!(scope_of("nodots"), None);
    }

    #[test]
    fn scope_separates_environments_and_projects() {
        let api = service_identity("p1", "production", "api");
        assert!(same_scope(&api, &service_identity("p1", "production", "worker")));
        assert!(!same_scope(&api, &service_identity("p1", "preview-7", "worker")));
        assert!(!same_scope(&api, &service_identity("p2", "production", "worker")));
        assert!(!same_scope(&api, "garbage"));
    }

    #[test]
    fn leaf_carries_its_identity_and_expiry() {
        let ca = create_ca("p1").unwrap();
        let id = service_identity("p1", "production", "api");
        let leaf = issue_leaf(&ca, &id, Duration::from_secs(7 * 24 * 3600)).unwrap();
        assert_eq!(dns_names(&der(&leaf.cert_pem)).unwrap(), [id]);
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let week = 7 * 24 * 3600;
        assert!((leaf.not_after - now - week).abs() < 60);
        assert!(leaf.key_pem.contains("PRIVATE KEY"));
    }

    #[test]
    fn leaf_is_signed_by_its_ca_and_is_not_a_ca() {
        let ca = create_ca("p1").unwrap();
        let other = create_ca("p2").unwrap();
        let leaf = issue_leaf(&ca, &service_identity("p1", "production", "api"), Duration::from_secs(3600)).unwrap();

        let ca_der = der(&ca.cert_pem);
        let other_der = der(&other.cert_pem);
        let leaf_der = der(&leaf.cert_pem);
        let (_, ca_cert) = X509Certificate::from_der(&ca_der).unwrap();
        let (_, other_cert) = X509Certificate::from_der(&other_der).unwrap();
        let (_, leaf_cert) = X509Certificate::from_der(&leaf_der).unwrap();

        assert_eq!(leaf_cert.issuer(), ca_cert.subject());
        assert!(leaf_cert.verify_signature(Some(ca_cert.public_key())).is_ok());
        assert!(leaf_cert.verify_signature(Some(other_cert.public_key())).is_err());
        assert!(!leaf_cert.is_ca());
        assert!(ca_cert.is_ca());
    }

    #[test]
    fn host_identities() {
        let id = host_identity("0123abcd");
        assert_eq!(id, "0123abcd.hosts.fyrtal.internal");
        assert_eq!(host_id_of(&id), Some("0123abcd"));
        assert_eq!(host_id_of("api.production.p1.fyrtal.internal"), None);
        assert_eq!(host_id_of("a.b.hosts.fyrtal.internal"), None);
        assert_eq!(host_id_of("hosts.fyrtal.internal"), None);
    }

    #[test]
    fn a_signed_request_certifies_the_requesters_key_under_the_signers_name() {
        let ca = create_ca("platform").unwrap();
        let request = new_key_and_csr().unwrap();
        let identity = host_identity("h1");
        let signed = sign_csr(&ca, &identity, &request.csr_pem, Duration::from_secs(3600)).unwrap();

        assert_eq!(dns_names(&der(&signed.cert_pem)).unwrap(), [identity]);
        // The certificate holds the public half of the key that never left the requester.
        let key = KeyPair::from_pem(&request.key_pem).unwrap();
        let cert_der = der(&signed.cert_pem);
        let (_, cert) = X509Certificate::from_der(&cert_der).unwrap();
        assert_eq!(cert.public_key().raw, key.public_key_der().as_slice());
        let ca_der = der(&ca.cert_pem);
        let (_, ca_cert) = X509Certificate::from_der(&ca_der).unwrap();
        assert!(cert.verify_signature(Some(ca_cert.public_key())).is_ok());
    }

    #[test]
    fn names_inside_a_request_are_ignored() {
        let ca = create_ca("platform").unwrap();
        let key = KeyPair::generate().unwrap();
        // A requester asking to be someone else.
        let csr = CertificateParams::new(vec!["admin.hosts.fyrtal.internal".to_string()])
            .unwrap()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap();
        let signed = sign_csr(&ca, &host_identity("h1"), &csr, Duration::from_secs(3600)).unwrap();
        assert_eq!(dns_names(&der(&signed.cert_pem)).unwrap(), ["h1.hosts.fyrtal.internal"]);
    }

    #[test]
    fn rejects_requests_that_are_damaged_or_not_requests() {
        let ca = create_ca("platform").unwrap();
        let request = new_key_and_csr().unwrap();
        // Flip a character in the middle of the encoded request.
        let mut lines: Vec<String> = request.csr_pem.lines().map(str::to_string).collect();
        let middle = lines.len() / 2;
        let line = &mut lines[middle];
        let swapped = if line.starts_with('A') { "B" } else { "A" };
        line.replace_range(0..1, swapped);
        let damaged = lines.join("\n");
        assert!(sign_csr(&ca, &host_identity("h1"), &damaged, Duration::from_secs(60)).is_err());
        assert!(sign_csr(&ca, &host_identity("h1"), "not a request", Duration::from_secs(60)).is_err());
        assert!(sign_csr(&ca, "h1.example.com", &request.csr_pem, Duration::from_secs(60)).is_err());
    }

    #[test]
    fn server_certificates_carry_ordinary_names_and_addresses() {
        let ca = create_ca("platform").unwrap();
        let leaf = issue_server(&ca, &["control.example.com".to_string(), "10.0.0.5".to_string()], Duration::from_secs(3600)).unwrap();
        assert_eq!(dns_names(&der(&leaf.cert_pem)).unwrap(), ["control.example.com"]);
        assert!(issue_server(&ca, &[], Duration::from_secs(3600)).is_err());
    }

    #[test]
    fn refuses_to_issue_for_a_name_outside_the_domain() {
        let ca = create_ca("p1").unwrap();
        assert!(issue_leaf(&ca, "api.example.com", Duration::from_secs(60)).is_err());
    }
}
