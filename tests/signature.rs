use sshcerts::{
    ssh::{PublicKeyKind, SshSignature, VerifiedSshSignature},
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
fn check_basic_parsing_sk_ed25519() {
    let _ =
        SshSignature::from_armored_string(include_str!("signatures/sk_ed25519_Test.sig")).unwrap();
}

#[test]
fn check_basic_parsing_ecdsa256() {
    let _ =
        SshSignature::from_armored_string(include_str!("signatures/ecdsa_256_1_Test.sig")).unwrap();
}

#[test]
fn check_basic_parsing_sk_ecdsa() {
    let _ =
        SshSignature::from_armored_string(include_str!("signatures/sk_ecdsa_Test.sig")).unwrap();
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
fn check_verification_ssh_keygen_variants() {
    let armored = include_str!("signatures/ed25519_1_Test.sig").trim_end();
    let (header, rest) = armored.split_once('\n').unwrap();
    let (body, footer) = rest.rsplit_once('\n').unwrap();

    // Replace the empty reserved field with a byte that isn't UTF-8
    let mut blob = base64::decode(body.replace('\n', "")).unwrap();
    let reserved = blob.windows(4).position(|w| w == b"file").unwrap() + 4;
    blob.splice(reserved..reserved + 4, [0, 0, 0, 1, 0xff].iter().copied());

    let variants = [
        format!("{} trailing text", armored),
        format!("{}trailing text", armored),
        format!("{}\n{} \n{}", header, body.replace('\n', " \n"), footer),
        format!("{}\n{} \t{}\n{}", header, &body[..10], &body[10..], footer),
        format!("{}\n{}\n{}", header, base64::encode(&blob), footer),
    ];

    let message = include_bytes!("messages/Test");
    for variant in &variants {
        let signature = SshSignature::from_armored_string(variant).expect(variant);
        VerifiedSshSignature::from_ssh_signature(message, signature, "file", None).expect(variant);
    }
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
fn check_verification_sk_ed25519() {
    let signature =
        SshSignature::from_armored_string(include_str!("signatures/sk_ed25519_Test.sig")).unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let public_key = PrivateKey::from_string(include_str!("keys/sk/ed25519"))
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
fn check_verification_sk_ecdsa() {
    let signature =
        SshSignature::from_armored_string(include_str!("signatures/sk_ecdsa_Test.sig")).unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let public_key = PrivateKey::from_string(include_str!("keys/sk/ecdsa"))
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
fn check_verification_sk_ed25519_pubkey_file() {
    let signature =
        SshSignature::from_armored_string(include_str!("signatures/sk_ed25519_Test.sig")).unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let public_key = PublicKey::from_string(include_str!("keys/sk/ed25519.pub")).unwrap();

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
fn check_verification_sk_pubkey_missing_application() {
    let signature =
        SshSignature::from_armored_string(include_str!("signatures/sk_ed25519_Test.sig")).unwrap();

    let message = include_bytes!("messages/Test").to_vec();
    let mut public_key = PublicKey::from_string(include_str!("keys/sk/ed25519.pub")).unwrap();
    if let PublicKeyKind::Ed25519(ref mut k) = public_key.kind {
        k.sk_application = None;
    }

    assert!(VerifiedSshSignature::from_ssh_signature(
        message.as_slice(),
        signature,
        "file",
        Some(public_key),
    )
    .is_err());
}
