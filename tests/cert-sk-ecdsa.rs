use sshcerts::ssh::{Certificate, PublicKey};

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
fn parse_sk_ecdsa384_as_key_and_ca() {
    let key = PublicKey::from_string(include_str!("keys/sk/ecdsa384.pub")).unwrap();

    let cert = Certificate::from_string(include_str!("certs/ecdsa384_sk-cert.pub")).unwrap();
    assert_eq!(cert.key, key);

    let cert = include_str!("certs/ed25519_signed_by_ecdsa384_sk-cert.pub");
    let cert = Certificate::from_string(cert).unwrap();
    assert_eq!(cert.signature_key, key);
}
