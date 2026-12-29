use std::collections::HashMap;
use std::sync::Mutex;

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
    /// host -> minted leaf, cached so a host gets one stable cert per
    /// session
    leaves: Mutex<HashMap<String, Certificate>>,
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
}
