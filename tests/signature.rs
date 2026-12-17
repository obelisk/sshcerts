use sshcerts::{
    ssh::{
        PublicKeyKind, Reader, SSHCertificateSigner, SshSignature, VerifiedSshSignature, Writer,
    },
    PrivateKey, PublicKey,
};

#[test]
fn check_basic_parsing_ed25519() {
    let _ =
        SshSignature::from_armored_string(include_str!("signatures/ed25519_1_Test.sig")).unwrap();
    let _ =
        SshSignature::from_armored_string(include_str!("signatures/ed25519_2_Test.sig")).unwrap();
}

#[test]
fn check_basic_parsing_ecdsa256() {
    let _ =
        SshSignature::from_armored_string(include_str!("signatures/ecdsa_256_1_Test.sig")).unwrap();
}

#[test]
fn check_basic_parsing_ecdsa384() {
    let _ =
        SshSignature::from_armored_string(include_str!("signatures/ecdsa_384_1_Test.sig")).unwrap();
}

#[test]
fn check_basic_parsing_rsa_2048() {
    let _ =
        SshSignature::from_armored_string(include_str!("signatures/rsa_2048_1_Test.sig")).unwrap();
}

#[test]
fn check_basic_parsing_rsa_sha2_256() {
    let _ =
        SshSignature::from_armored_string(include_str!("signatures/rsa-sha2-256-4096_Test.sig"))
            .unwrap();
}

#[test]
fn check_basic_parsing_rsa_sha2_512() {
    let _ =
        SshSignature::from_armored_string(include_str!("signatures/rsa-sha2-512-4096_Test.sig"))
            .unwrap();

    let _ =
        SshSignature::from_armored_string(include_str!("signatures/rsa-sha2-512-8192_Test.sig"))
            .unwrap();
}

#[test]
fn check_verification_ed25519() {
    let signature =
        SshSignature::from_armored_string(include_str!("signatures/ed25519_1_Test.sig")).unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let public_key = PrivateKey::from_string(include_str!("keys/unencrypted/ed25519_1"))
        .unwrap()
        .pubkey
        .clone();

    let _verified_signature = VerifiedSshSignature::from_ssh_signature(
        message.as_slice(),
        signature,
        "file",
        Some(public_key),
    )
    .expect("Failed to verify signature");
}

#[test]
fn check_verification_ecdsa_256() {
    let signature =
        SshSignature::from_armored_string(include_str!("signatures/ecdsa_256_1_Test.sig")).unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let public_key = PrivateKey::from_string(include_str!("keys/unencrypted/ecdsa_256_1"))
        .unwrap()
        .pubkey
        .clone();

    let _verified_signature = VerifiedSshSignature::from_ssh_signature(
        message.as_slice(),
        signature,
        "file",
        Some(public_key),
    )
    .expect("Failed to verify signature");
}

#[test]
fn check_verification_sk_signatures() {
    let message = include_bytes!("messages/Test");
    for (armored, public) in [
        (
            include_str!("signatures/sk_ed25519_Test.sig"),
            include_str!("keys/sk/ed25519.pub"),
        ),
        (
            include_str!("signatures/sk_ecdsa_Test.sig"),
            include_str!("keys/sk/ecdsa.pub"),
        ),
        (
            include_str!("signatures/sk_ecdsa384_Test.sig"),
            include_str!("keys/sk/ecdsa384.pub"),
        ),
    ] {
        let mut signature = SshSignature::from_armored_string(armored).unwrap();
        let key = PublicKey::from_string(public).unwrap();
        VerifiedSshSignature::from_ssh_signature(message, signature.clone(), "file", Some(key))
            .unwrap();

        // The signature covers the counter, including its last byte.
        *signature.signature.last_mut().unwrap() ^= 1;
        assert!(
            VerifiedSshSignature::from_ssh_signature(message, signature, "file", None).is_err()
        );
    }
}

#[test]
fn reject_malformed_sk_ecdsa384_signatures() {
    let message = include_bytes!("messages/Test");
    let signature =
        SshSignature::from_armored_string(include_str!("signatures/sk_ecdsa384_Test.sig")).unwrap();
    let mut reader = Reader::new(&signature.signature);
    let name = reader.read_string().unwrap();
    let mut scalars = reader.read_bytes().unwrap();
    let flags_and_counter = reader.read_raw_bytes(5).unwrap();

    let verify = |name: &str, scalars: &[u8], flags_and_counter: &[u8]| {
        let mut blob = Writer::new();
        blob.write_string(name);
        blob.write_bytes(scalars);
        blob.write_raw_bytes(flags_and_counter);
        let mut candidate = signature.clone();
        candidate.signature = blob.into_bytes();
        VerifiedSshSignature::from_ssh_signature(message, candidate, "file", None)
    };
    assert!(verify("ecdsa-sha2-nistp384", &scalars, &flags_and_counter).is_err());

    let mut extra_fields = flags_and_counter.clone();
    extra_fields.push(0);
    assert!(verify(&name, &scalars, &extra_fields).is_err());
    scalars.push(0);
    assert!(verify(&name, &scalars, &flags_and_counter).is_err());
}

#[test]
fn check_verification_ecdsa_384() {
    let signature =
        SshSignature::from_armored_string(include_str!("signatures/ecdsa_384_1_Test.sig")).unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let public_key = PrivateKey::from_string(include_str!("keys/unencrypted/ecdsa_384_1"))
        .unwrap()
        .pubkey
        .clone();

    let _verified_signature = VerifiedSshSignature::from_ssh_signature(
        message.as_slice(),
        signature,
        "file",
        Some(public_key),
    )
    .expect("Failed to verify signature");
}

#[test]
fn check_verification_rsa_2048() {
    let signature =
        SshSignature::from_armored_string(include_str!("signatures/rsa_2048_1_Test.sig")).unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let public_key = PrivateKey::from_string(include_str!("keys/unencrypted/rsa_2048_1"))
        .unwrap()
        .pubkey
        .clone();

    let _verified_signature = VerifiedSshSignature::from_ssh_signature(
        message.as_slice(),
        signature,
        "file",
        Some(public_key),
    )
    .expect("Failed to verify signature");
}

#[test]
fn check_verification_rsa_sha2_256() {
    let signature =
        SshSignature::from_armored_string(include_str!("signatures/rsa-sha2-256-4096_Test.sig"))
            .unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let public_key = PrivateKey::from_string(include_str!("keys/unencrypted/rsa-sha2-256-4096"))
        .unwrap()
        .pubkey
        .clone();

    let _verified_signature = VerifiedSshSignature::from_ssh_signature(
        message.as_slice(),
        signature,
        "file",
        Some(public_key),
    )
    .expect("Failed to verify signature");
}

#[test]
fn check_verification_rsa_sha2_512() {
    let signature =
        SshSignature::from_armored_string(include_str!("signatures/rsa-sha2-512-4096_Test.sig"))
            .unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let public_key = PrivateKey::from_string(include_str!("keys/unencrypted/rsa-sha2-512-4096"))
        .unwrap()
        .pubkey
        .clone();

    let _verified_signature = VerifiedSshSignature::from_ssh_signature(
        message.as_slice(),
        signature,
        "file",
        Some(public_key),
    )
    .expect("Failed to verify signature");

    let signature =
        SshSignature::from_armored_string(include_str!("signatures/rsa-sha2-512-8192_Test.sig"))
            .unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let public_key = PrivateKey::from_string(include_str!("keys/unencrypted/rsa-sha2-512-8192"))
        .unwrap()
        .pubkey
        .clone();

    let _verified_signature = VerifiedSshSignature::from_ssh_signature(
        message.as_slice(),
        signature,
        "file",
        Some(public_key),
    )
    .expect("Failed to verify signature");
}

#[test]
fn check_verification_rsa_sha2_512_pubkey_file() {
    let signature =
        SshSignature::from_armored_string(include_str!("signatures/rsa-sha2-512-4096_Test.sig"))
            .unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let public_key =
        PublicKey::from_string(include_str!("keys/public/rsa-sha2-512-4096.pub")).unwrap();

    let _verified_signature = VerifiedSshSignature::from_ssh_signature(
        message.as_slice(),
        signature,
        "file",
        Some(public_key),
    )
    .expect("Failed to verify signature");
}

#[test]
fn check_verification_wrong_pubkey() {
    let signature =
        SshSignature::from_armored_string(include_str!("signatures/ed25519_1_Test.sig")).unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let public_key = PrivateKey::from_string(include_str!("keys/unencrypted/ed25519_2"))
        .unwrap()
        .pubkey
        .clone();

    assert!(VerifiedSshSignature::from_ssh_signature(
        message.as_slice(),
        signature,
        "file",
        Some(public_key),
    )
    .is_err());
}

#[test]
fn sk_signing_and_verification_require_an_application() {
    let message = include_bytes!("messages/Test");
    let mut key = PrivateKey::from_string(include_str!("keys/sk/ed25519")).unwrap();
    let PublicKeyKind::Ed25519(public) = &mut key.pubkey.kind else {
        panic!("expected an Ed25519 key");
    };
    public.sk_application = None;
    assert!(key.sign(message).is_none());

    let mut signature =
        SshSignature::from_armored_string(include_str!("signatures/sk_ed25519_Test.sig")).unwrap();
    signature.pubkey = key.pubkey.clone();
    assert!(VerifiedSshSignature::from_ssh_signature(message, signature, "file", None).is_err());
}
