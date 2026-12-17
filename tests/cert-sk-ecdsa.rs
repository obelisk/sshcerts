use sshcerts::{Certificate, PublicKey};

#[test]
fn sk_ecdsa384_as_subject_and_ca() {
    let key = PublicKey::from_string(include_str!("keys/sk/ecdsa384.pub")).unwrap();
    let subject = include_str!("certs/ecdsa384_sk-cert.pub");
    let cert = Certificate::from_string(subject).unwrap();
    assert_eq!(cert.key, key);
    assert_eq!(cert.key_type.name, key.key_type.as_cert_name());
    assert_eq!(cert.key_type.short_name, "ECDSA384-SK-CERT");
    assert!(cert.clone().add_signature(&cert.signature).is_ok());

    let wrong_type = subject.replacen("nistp384", "nistp256", 1);
    assert!(Certificate::from_string(&wrong_type).is_err());

    let signed = include_str!("certs/ed25519_signed_by_ecdsa384_sk-cert.pub");
    assert_eq!(Certificate::from_string(signed).unwrap().signature_key, key);
}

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
