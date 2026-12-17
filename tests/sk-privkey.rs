use sshcerts::ssh::{PrivateKey, PrivateKeyKind, PublicKey, TouchRequirement};

#[test]
fn roundtrip_sk_private_keys() {
    for (encoded, public) in [
        (
            include_str!("keys/sk/ed25519"),
            include_str!("keys/sk/ed25519.pub"),
        ),
        (
            include_str!("keys/sk/ecdsa"),
            include_str!("keys/sk/ecdsa.pub"),
        ),
        // The P-384 fixture has a synthetic handle and nonempty reserved bytes.
        (
            include_str!("keys/sk/ecdsa384"),
            include_str!("keys/sk/ecdsa384.pub"),
        ),
    ] {
        let mut private = PrivateKey::from_string(encoded).unwrap();
        assert_eq!(private.pubkey, PublicKey::from_string(public).unwrap());
        assert_eq!(private.touch_requirement(), TouchRequirement::Required);

        let mut out = Vec::new();
        private.write(&mut out).unwrap();
        assert_eq!(out, encoded.as_bytes());

        let (flags, reserved) = match &mut private.kind {
            PrivateKeyKind::Ed25519Sk(key) => (&mut key.flags, &mut key.reserved),
            PrivateKeyKind::EcdsaSk(key) => (&mut key.flags, &mut key.reserved),
            _ => panic!("expected a security key"),
        };
        // User verification (0x04) is independent of the touch requirement (0x01).
        *flags = 0x04;
        reserved.push(0xff);

        out.clear();
        private.write(&mut out).unwrap();
        let encoded = String::from_utf8(out).unwrap();
        let decoded = PrivateKey::from_string(&encoded).unwrap();
        assert_eq!(decoded, private);
        assert_eq!(decoded.touch_requirement(), TouchRequirement::NotRequired);
    }
}

#[test]
fn non_sk_private_key_touch_requirement_is_not_required() {
    let privkey = PrivateKey::from_string(include_str!("keys/unencrypted/ed25519_1")).unwrap();

    assert_eq!(privkey.touch_requirement(), TouchRequirement::NotRequired);
}
