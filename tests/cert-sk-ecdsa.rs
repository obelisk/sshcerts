use sshcerts::ssh::{CertType, Certificate, PublicKey};

#[test]
fn parse_ed15519_signed_by_sk_ecdsa() {
    let cert = Certificate::from_string(include_str!("certs/ed25519_signed_by_ecdsa_sk-cert.pub"));
    assert!(cert.is_ok());
    let cert = cert.unwrap();
    assert_eq!(
        cert.key.fingerprint().hash,
        "tUSfkfiocNgVTbFE2caqokLbZlw7G6qwMHLFZRAn2yk"
    );
    assert_eq!(
        cert.signature_key.fingerprint().hash,
        "Ylfgx0U2M9/IVN0+b5/IxdNeVCotsdrRZ5lu5FG2ouc"
    );
}

#[test]
fn display_distinguishes_sk_ecdsa_certificate_from_plain_key() {
    let key = PublicKey::from_string(include_str!("keys/sk/ecdsa.pub")).unwrap();
    let cert = Certificate::builder(&key, CertType::User, &key).unwrap();

    let display = format!("{cert:#}");
    assert!(display.contains("Public Key: ECDSA-SK-CERT "), "{display}");
    assert!(display.contains("Signing CA: ECDSA-SK "), "{display}");
}
