use sshcerts::ssh::{CertType, Certificate};

mod certs;

#[test]
fn check_pubkey_extracts_from_certificate_correctly_ed25519() {
    let cert = Certificate::from_string(include_str!("certs/ed25519_signed_by_ed25519-cert.pub"));
    let user_pubkey =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDRlrLwx21DZPH4pLkK6cJBn2bvGS3PGqwqa61XgwVkH";
    assert!(cert.is_ok());
    let cert = cert.unwrap();
    assert_eq!(format!("{}", cert.key), user_pubkey);
}

#[test]
fn check_pubkey_extracts_from_certificate_correctly_ecdsa384() {
    let cert = Certificate::from_string(include_str!("certs/ecdsa384_signed_by_ecdsa384-cert.pub"));
    let user_pubkey = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBFLokpkryGhSfa6c1XkoYYdSghpoc5OAKn+y3vTAfw6Bi+Q6Y1vJV81jCoTPWQoxgp4wZ+2vXYytUuaiwAc03KHKazsCCTUUR9FHKafx8E20Pub67yTRpBCU9JTF2lIjkw==";
    assert!(cert.is_ok());
    let cert = cert.unwrap();
    assert_eq!(format!("{}", cert.key), user_pubkey);
}

#[test]
fn check_pubkey_extracts_from_certificate_correctly_eed25519_sk() {
    let cert =
        Certificate::from_string(include_str!("certs/ed25519_sk_signed_by_ecdsa384-cert.pub"));
    let user_pubkey = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIGYMHSzST3lQhQKYYSdosWFQZiP2YSFwCySgOyC93jWCAAAABHNzaDo=";
    assert!(cert.is_ok());
    let cert = cert.unwrap();
    assert_eq!(format!("{}", cert.key), user_pubkey);
}

#[test]
fn signed_certificates_round_trip_as_bytes_and_text() {
    let certs::TestKeys { ca, subjects } = certs::TestKeys::load();

    for key in &subjects {
        let user = Certificate::builder(key, CertType::User, &ca.pubkey)
            .unwrap()
            .key_id("alice")
            .principal("alice")
            .principal("admin")
            .critical_option("verify-required", "")
            .critical_option("force-command", "/bin/true")
            .extension("permit-pty", "")
            .extension("role@example.com", "operator");
        let host = Certificate::builder(key, CertType::Host, &ca.pubkey)
            .unwrap()
            .key_id("host")
            .principal("host.example.com");
        let minimal = Certificate::builder(key, CertType::User, &ca.pubkey).unwrap();

        for (cert, comment) in [(user, Some("alice")), (host, Some("host")), (minimal, None)] {
            let case = format!("{} {} {:?}", key.key_type.name, cert.cert_type, cert.key_id);
            let signed = cert.valid_before(u64::MAX).sign(&ca).expect(&case);
            let binary = Certificate::from_bytes(&signed.serialized).expect(&case);
            assert_eq!(binary.critical_options, signed.critical_options, "{case}");
            assert_eq!(binary.extensions, signed.extensions, "{case}");
            assert_eq!(binary.tbs_certificate(), signed.tbs_certificate(), "{case}");
            assert_eq!(binary.signature, signed.signature, "{case}");
            assert_eq!(binary.serialized, signed.serialized, "{case}");

            let mut text = Certificate::from_string(&signed.to_string()).expect(&case);
            assert_eq!(binary.comment, None, "{case}");
            assert_eq!(text.comment.take().as_deref(), comment, "{case}");
            assert_eq!(text, binary, "{case}");
        }
    }
}

#[test]
fn skip_unsupported_extension_and_preserve_the_signed_certificate() {
    // The department@example.com extension holds two strings, which we can't
    // read, but we should still get the permit-pty flag that follows it.
    let line = include_str!("certs/custom-extension-cert.pub").trim_end();
    let text = Certificate::from_string(line).unwrap();
    assert!(!text.extensions.contains_key("department@example.com"));
    assert_eq!(text.extensions["permit-pty"], "");
    assert_eq!(text.to_string(), line);

    let binary = Certificate::from_bytes(&text.serialized).unwrap();
    assert_eq!(binary.comment("fixture"), text);
}

#[test]
fn reject_duplicate_name_after_an_unsupported_extension() {
    // Here department@example.com shows up a second time, as a flag.
    let line = include_str!("certs/duplicate-custom-extension-cert.pub");
    assert!(matches!(
        Certificate::from_string(line),
        Err(sshcerts::error::Error::InvalidFormat)
    ));
}

#[test]
fn reject_trailing_bytes_after_signature() {
    let cert =
        Certificate::from_string(include_str!("certs/ed25519_signed_by_ed25519-cert.pub")).unwrap();
    let mut bytes = cert.serialized;
    bytes.push(0);
    assert!(Certificate::from_bytes(&bytes).is_err());
}
