use crate::{
    error::Error,
    ssh::{EcdsaSkPrivateKey, Ed25519SkPrivateKey, PrivateKeyKind, PublicKeyKind},
    PrivateKey, PublicKey, TouchRequirement,
};

#[cfg(any(feature = "fido-support"))]
mod ctap2_hid;
#[cfg(any(feature = "fido-support"))]
use ctap2_hid::generate_key;

#[cfg(any(feature = "fido-support-mozilla"))]
mod mozilla;
#[cfg(any(feature = "fido-support-mozilla"))]
use mozilla::generate_key;

use super::verification::{verify_auth_data, ValidAttestation};

// COSE algorithm values
const ES256: i32 = -7;
const EDDSA: i32 = -8;
const ES384: i32 = -35;

/// Generate a new Ed25519 SSH key on a FIDO/U2F device
#[deprecated(note = "use `generate_new_ed25519_ssh_key` instead")]
pub fn generate_new_ssh_key(
    application: &str,
    comment: &str,
    pin: Option<String>,
    device_path: Option<String>,
) -> Result<FIDOSSHKey, Error> {
    generate_new_ed25519_ssh_key(application, comment, pin, device_path)
}

/// Generate a new Ed25519 SSH key on a FIDO/U2F device
pub fn generate_new_ed25519_ssh_key(
    application: &str,
    comment: &str,
    pin: Option<String>,
    device_path: Option<String>,
) -> Result<FIDOSSHKey, Error> {
    generate_key(application, comment, pin, device_path, EDDSA)
}

/// Generate a new P-256 SSH key on a FIDO/U2F device
pub fn generate_new_p256_ssh_key(
    application: &str,
    comment: &str,
    pin: Option<String>,
    device_path: Option<String>,
) -> Result<FIDOSSHKey, Error> {
    generate_key(application, comment, pin, device_path, ES256)
}

/// Generate a new P-384 SSH key on a FIDO/U2F device. This needs the
/// `fido-support-mozilla` feature and not all devices support it.
pub fn generate_new_p384_ssh_key(
    application: &str,
    comment: &str,
    pin: Option<String>,
    device_path: Option<String>,
) -> Result<FIDOSSHKey, Error> {
    generate_key(application, comment, pin, device_path, ES384)
}

fn private_key_kind(
    pubkey: &PublicKey,
    flags: u8,
    handle: Vec<u8>,
    pin: Option<String>,
    device_path: Option<String>,
) -> PrivateKeyKind {
    match pubkey.kind {
        PublicKeyKind::Ecdsa(_) => PrivateKeyKind::EcdsaSk(EcdsaSkPrivateKey {
            flags,
            handle,
            reserved: vec![],
            pin,
            device_path,
        }),
        _ => PrivateKeyKind::Ed25519Sk(Ed25519SkPrivateKey {
            flags,
            handle,
            reserved: vec![],
            pin,
            device_path,
        }),
    }
}

/// The attestation data, signature, and chain for a generated SSH key
#[derive(Debug)]
pub struct U2FAttestation {
    /// A blob that contains all public information that we can also verify with
    /// the attestation chain
    pub auth_data: Vec<u8>,
    /// The signature over the hash of the auth data
    pub auth_data_sig: Vec<u8>,
    /// The certificate that generated the signature over the auth data
    pub intermediate: Vec<u8>,
    /// The challenge that generated and is included in the signature
    pub challenge: Vec<u8>,
    /// The algorithm that was used to generate the signature (COSE value)
    pub alg: i32,
}

/// A generated SSH key that was generated with a FIDO/U2F key
#[derive(Debug)]
pub struct FIDOSSHKey {
    /// Private key handle to the new SSH Key on the hardware token
    pub private_key: PrivateKey,
    /// The U2F attestation data
    pub attestation: U2FAttestation,
}

impl U2FAttestation {
    /// Verify the attestation data, signature, and chain are valid
    pub fn verify(&self) -> Result<ValidAttestation, Error> {
        verify_auth_data(
            &self.auth_data,
            &self.auth_data_sig,
            &self.challenge,
            self.alg,
            &self.intermediate,
            None,
        )
    }
}

impl FIDOSSHKey {
    /// Returns the touch requirement for this generated FIDO key.
    pub fn touch_requirement(&self) -> TouchRequirement {
        self.private_key.touch_requirement()
    }
}
