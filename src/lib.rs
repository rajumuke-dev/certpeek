//! Inspect X.509 certificates: identity, validity window, key type and fingerprint.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use x509_parser::extensions::GeneralName;
use x509_parser::pem::Pem;
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

#[derive(Debug, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ok,
    Expiring,
    Expired,
    NotYetValid,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub days_left: i64,
    pub status: Status,
    pub key: String,
    pub sans: Vec<String>,
    pub is_ca: bool,
    pub sha256: String,
}

/// Splits input into DER certificates. Accepts one or more PEM blocks, or a single DER certificate.
pub fn split_certs(input: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if !input.windows(10).any(|w| w == b"-----BEGIN") {
        return Ok(vec![input.to_vec()]);
    }
    let mut certs = Vec::new();
    for pem in Pem::iter_from_buffer(input) {
        let pem = pem.map_err(|e| format!("invalid PEM: {e}"))?;
        if pem.label == "CERTIFICATE" {
            certs.push(pem.contents);
        }
    }
    if certs.is_empty() {
        return Err("no CERTIFICATE PEM block found".into());
    }
    Ok(certs)
}

/// Inspects one DER certificate. `now` is Unix seconds; certificates ending within `warn_days` are `Expiring`.
pub fn inspect(der: &[u8], now: i64, warn_days: i64) -> Result<Report, String> {
    let (rest, cert) =
        X509Certificate::from_der(der).map_err(|e| format!("invalid certificate: {e}"))?;
    if !rest.is_empty() {
        return Err("trailing data after certificate".into());
    }
    let validity = cert.validity();
    let not_before = validity.not_before.timestamp();
    let not_after = validity.not_after.timestamp();
    let days_left = (not_after - now).div_euclid(86_400);
    let status = if now < not_before {
        Status::NotYetValid
    } else if now > not_after {
        Status::Expired
    } else if days_left < warn_days {
        Status::Expiring
    } else {
        Status::Ok
    };
    let sans = match cert.subject_alternative_name() {
        Ok(Some(ext)) => ext.value.general_names.iter().map(general_name).collect(),
        Ok(None) => Vec::new(),
        Err(e) => return Err(format!("invalid subjectAltName: {e}")),
    };
    let is_ca = matches!(cert.basic_constraints(), Ok(Some(bc)) if bc.value.ca);
    let sha256 = Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    Ok(Report {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial: cert.raw_serial_as_string(),
        not_before: validity.not_before.to_string(),
        not_after: validity.not_after.to_string(),
        days_left,
        status,
        key: key_type(cert.public_key()),
        sans,
        is_ca,
        sha256,
    })
}

fn general_name(name: &GeneralName) -> String {
    match name {
        GeneralName::DNSName(s) => format!("DNS:{s}"),
        GeneralName::RFC822Name(s) => format!("email:{s}"),
        GeneralName::URI(s) => format!("URI:{s}"),
        GeneralName::IPAddress(b) => <[u8; 4]>::try_from(*b)
            .map(IpAddr::from)
            .or_else(|_| <[u8; 16]>::try_from(*b).map(IpAddr::from))
            .map_or_else(|_| format!("IP:{b:02X?}"), |ip| format!("IP:{ip}")),
        other => format!("{other:?}"),
    }
}

fn key_type(spki: &SubjectPublicKeyInfo) -> String {
    let alg = spki.algorithm.algorithm.to_id_string();
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string());
    let name = match (alg.as_str(), curve.as_deref()) {
        ("1.2.840.113549.1.1.1", _) => {
            return match spki.parsed() {
                Ok(PublicKey::RSA(k)) => format!("RSA {}", k.key_size()),
                _ => "RSA".into(),
            }
        }
        ("1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7")) => "ECDSA P-256",
        ("1.2.840.10045.2.1", Some("1.3.132.0.34")) => "ECDSA P-384",
        ("1.2.840.10045.2.1", Some("1.3.132.0.35")) => "ECDSA P-521",
        ("1.2.840.10045.2.1", _) => "ECDSA",
        ("1.3.101.112", _) => "Ed25519",
        ("1.3.101.113", _) => "Ed448",
        ("2.16.840.1.101.3.4.3.17", _) => "ML-DSA-44 (post-quantum)",
        ("2.16.840.1.101.3.4.3.18", _) => "ML-DSA-65 (post-quantum)",
        ("2.16.840.1.101.3.4.3.19", _) => "ML-DSA-87 (post-quantum)",
        ("2.16.840.1.101.3.4.4.1", _) => "ML-KEM-512 (post-quantum)",
        ("2.16.840.1.101.3.4.4.2", _) => "ML-KEM-768 (post-quantum)",
        ("2.16.840.1.101.3.4.4.3", _) => "ML-KEM-1024 (post-quantum)",
        (other, _) => return format!("unknown ({other})"),
    };
    name.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::time::{Duration, OffsetDateTime};
    use rcgen::{CertificateParams, KeyPair};

    const NOW: i64 = 1_800_000_000;

    fn make(from_days: i64, to_days: i64) -> rcgen::Certificate {
        let now = OffsetDateTime::from_unix_timestamp(NOW).unwrap();
        let mut params = CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        params.not_before = now + Duration::days(from_days);
        params.not_after = now + Duration::days(to_days);
        params.self_signed(&KeyPair::generate().unwrap()).unwrap()
    }

    fn status(from_days: i64, to_days: i64) -> Status {
        inspect(make(from_days, to_days).der(), NOW, 30)
            .unwrap()
            .status
    }

    #[test]
    fn classifies_validity_window() {
        assert_eq!(status(-1, 90), Status::Ok);
        assert_eq!(status(-1, 10), Status::Expiring);
        assert_eq!(status(-90, -1), Status::Expired);
        assert_eq!(status(1, 90), Status::NotYetValid);
    }

    #[test]
    fn reports_sans_key_and_fingerprint() {
        let r = inspect(make(-1, 90).der(), NOW, 30).unwrap();
        assert_eq!(r.sans, ["DNS:example.com"]);
        assert_eq!(r.key, "ECDSA P-256");
        assert_eq!(r.days_left, 90);
        assert_eq!(r.sha256.len(), 32 * 3 - 1);
        assert!(!r.is_ca);
    }

    #[test]
    fn splits_pem_bundle_and_accepts_der() {
        let (a, b) = (make(-1, 90), make(-1, 90));
        let bundle = format!("{}{}", a.pem(), b.pem());
        let certs = split_certs(bundle.as_bytes()).unwrap();
        assert_eq!(certs, vec![a.der().to_vec(), b.der().to_vec()]);
        assert_eq!(split_certs(a.der()).unwrap(), vec![a.der().to_vec()]);
    }

    #[test]
    fn rejects_garbage_and_non_certificate_pem() {
        assert!(inspect(b"not a certificate", NOW, 30).is_err());
        let key_only = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        assert!(split_certs(key_only).is_err());
    }
}
