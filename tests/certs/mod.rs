use sshcerts::{PrivateKey, PublicKey};

pub struct TestKeys {
    pub ca: PrivateKey,
    pub subjects: [PublicKey; 5],
}

impl TestKeys {
    pub fn load() -> Self {
        let ca = PrivateKey::from_string(include_str!("../keys/unencrypted/ed25519_1")).unwrap();
        let subjects = [
            ca.pubkey.clone(),
            PublicKey::from_string(include_str!("../keys/public/k1.pub")).unwrap(),
            PublicKey::from_string(include_str!("../keys/public/rsa-sha2-256-4096.pub")).unwrap(),
            PublicKey::from_string(include_str!("../keys/sk/ed25519.pub")).unwrap(),
            PublicKey::from_string(include_str!("../keys/sk/ecdsa.pub")).unwrap(),
        ];
        Self { ca, subjects }
    }
}
