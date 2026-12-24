use sshcerts::{
    ssh::{SshSignature, VerifiedSshSignature},
    PrivateKey,
};

#[test]
fn ensure_verification_fail_ecdsa_256_bitflip() {
    let signature = SshSignature::from_armored_string(include_str!(
        "signatures_bad/ecdsa_256_1_bitflip_Test.sig"
    ))
    .unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let public_key = PrivateKey::from_string(include_str!("keys/unencrypted/ecdsa_256_1"))
        .unwrap()
        .pubkey
        .clone();

    let vs = VerifiedSshSignature::from_ssh_signature(
        message.as_slice(),
        signature,
        "file",
        Some(public_key),
    );

    assert!(vs.is_err());
}

#[test]
fn ensure_parse_fail_ed25519_emptynamespace() {
    let signature = SshSignature::from_armored_string(include_str!(
        "signatures_bad/ed25519_1_empty-namespace_Test.sig"
    ));

    assert!(signature.is_err());
}

#[test]
fn ensure_parse_fail_footer_not_on_own_line() {
    let armored = include_str!("signatures/ed25519_1_Test.sig");
    let footer = "-----END SSH SIGNATURE-----";

    for prefix in &["", " "] {
        let joined = armored.replace(&format!("\n{}", footer), &format!("{}{}", prefix, footer));
        assert!(SshSignature::from_armored_string(&joined).is_err());
    }

    let indented = armored.replace(footer, &format!(" {}", footer));
    assert!(SshSignature::from_armored_string(&indented).is_err());
}
