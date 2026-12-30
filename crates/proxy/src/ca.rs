use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, IsCa,
    Issuer, KeyPair,
};

pub struct Ca {
    /// Self-signed CA certificate; serialized to PEM for trust-store
    /// install
    cert: Certificate,
    /// Signs leaf certs; owns the CA params and key
    issuer: Issuer<'static, KeyPair>,
    /// host -> minted leaf cert + its key, cached so a host gets one
    /// stable identity per session
    leaves: Mutex<HashMap<String, Arc<(Certificate, KeyPair)>>>,
}

impl Ca {
    /// Create a brand-new self-signed CA
    pub fn generate() -> Result<Self> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "siteglass CA");

        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        let issuer = Issuer::new(params, key);

        Ok(Self { cert, issuer, leaves: Mutex::new(HashMap::new()) })
    }

    /// Mint (or fetch from cache) the leaf certificate for `host`.
    pub fn leaf_for(
        &self,
        host: &str,
    ) -> Result<Arc<(Certificate, KeyPair)>> {
        if let Some(leaf) = self.leaves.lock().unwrap().get(host) {
            return Ok(Arc::clone(leaf));
        }

        let mut params = CertificateParams::new(vec![host.to_string()])?;
        params.is_ca = IsCa::ExplicitNoCa;
        params.distinguished_name.push(DnType::CommonName, host);
        params.use_authority_key_identifier_extension = true;

        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.issuer)?;

        let mut cache = self.leaves.lock().unwrap();
        // re-check: another thread may have minted it while we generated
        Ok(Arc::clone(
            cache
                .entry(host.to_string())
                .or_insert_with(|| Arc::new((cert, key))),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_generates_and_round_trips_as_ca() {
        let ca = Ca::generate().unwrap();
        let (_, cert) =
            x509_parser::parse_x509_certificate(ca.cert.der().as_ref())
                .expect("cert parses as X.509");

        let bc = cert
            .basic_constraints()
            .expect("extension iteration succeeds")
            .expect("BasicConstraints present");
        assert!(bc.value.ca, "BasicConstraints must say CA:TRUE");
    }

    #[test]
    fn generated_cas_are_distinct() {
        let a = Ca::generate().unwrap();
        let b = Ca::generate().unwrap();
        assert_ne!(
            a.issuer.key().serialize_der().as_slice(),
            b.issuer.key().serialize_der().as_slice(),
        );
    }

    #[test]
    fn leaf_is_cached_per_host() {
        let ca = Ca::generate().unwrap();
        let a = ca.leaf_for("example.com").unwrap();
        let b = ca.leaf_for("example.com").unwrap();
        assert!(
            Arc::ptr_eq(&a, &b),
            "same host must return the same cached leaf"
        );
    }

    #[test]
    fn leaves_differ_across_hosts() {
        let ca = Ca::generate().unwrap();
        let a = ca.leaf_for("example.com").unwrap();
        let b = ca.leaf_for("example.org").unwrap();
        assert_ne!(a.0.der(), b.0.der());
    }

    #[test]
    fn leaf_host_host_san_and_is_not_a_ca() {
        let ca = Ca::generate().unwrap();
        let (cert, _) = &*ca.leaf_for("example.com").unwrap();

        let (_, parsed) =
            x509_parser::parse_x509_certificate(cert.der().as_ref())
                .expect("leaf parses as X.509");

        assert!(parsed.is_ca() == false, "leaf must not be CA");
        let sans = parsed
            .subject_alternative_name()
            .expect("failed to parse SAN extension")
            .expect("SAN present");
        assert!(
            sans.value.general_names.iter().any(|name| {
                match name {
                    x509_parser::extensions::GeneralName::DNSName(
                        dns,
                    ) => *dns == "example.com",
                    _ => false,
                }
            }),
            "SAN must contain the host"
        );
    }
}
