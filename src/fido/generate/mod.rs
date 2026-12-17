use super::verification::{verify_auth_data, ValidAttestation};
use ring::digest;

use crate::{
    error::Error,
    ssh::{EcdsaSkPrivateKey, Ed25519SkPrivateKey, PrivateKeyKind, SSH_SK_USER_PRESENCE_REQD},
    PrivateKey, TouchRequirement,
};

#[cfg(not(feature = "fido-support-mozilla"))]
mod ctap2_hid;
#[cfg(not(feature = "fido-support-mozilla"))]
use ctap2_hid::make_credential;

#[cfg(feature = "fido-support-mozilla")]
mod mozilla;
#[cfg(feature = "fido-support-mozilla")]
use mozilla::make_credential;

/// SSH credential algorithms and their COSE identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyAlgorithm {
    /// Ed25519 (EdDSA).
    Ed25519 = -8,
    /// ECDSA with NIST P-256 and SHA-256 (ES256).
    EcdsaP256 = -7,
    /// ECDSA with NIST P-384 and SHA-384 (ES384).
    EcdsaP384 = -35,
}

/// Generate an Ed25519 SSH key on a FIDO device.
pub fn generate_new_ssh_key(
    application: &str,
    comment: &str,
    pin: Option<String>,
    device_path: Option<String>,
) -> Result<FIDOSSHKey, Error> {
    generate_new_ssh_key_with_algorithm(
        application,
        comment,
        pin,
        device_path,
        KeyAlgorithm::Ed25519,
    )
}

/// Generate a FIDO SSH key using only the requested credential algorithm.
///
/// P-384 requires `fido-support-mozilla` and an ES384-capable authenticator.
/// Mozilla takes precedence when both backends are enabled. Only CTAP-HID
/// uses `device_path` to select a device.
///
/// ```no_run
/// use sshcerts::fido::generate::{generate_new_ssh_key_with_algorithm, KeyAlgorithm};
///
/// let key = generate_new_ssh_key_with_algorithm(
///     "ssh:", "work", None, None, KeyAlgorithm::EcdsaP384,
/// )?;
/// println!("{}", key.private_key.pubkey);
/// # Ok::<(), sshcerts::error::Error>(())
/// ```
pub fn generate_new_ssh_key_with_algorithm(
    application: &str,
    comment: &str,
    pin: Option<String>,
    device_path: Option<String>,
    algorithm: KeyAlgorithm,
) -> Result<FIDOSSHKey, Error> {
    let attestation = make_credential(
        application,
        pin.as_deref(),
        device_path.as_deref(),
        algorithm,
    )?;
    let auth = attestation.verify()?.auth_data;
    let rpid_hash = digest::digest(&digest::SHA256, application.as_bytes());
    if auth.cose_key.algorithm != algorithm as i128 || auth.rpid_hash != rpid_hash.as_ref() {
        return Err(Error::KeyTypeMismatch);
    }

    let pubkey = auth.ssh_public_key(application)?;
    // Preserve each backend's Ed25519 metadata. Mozilla selects the device
    // itself, and CTAP-HID only reported the UP, UV, AT and ED flags.
    let (ed25519_flags, device_path) = if cfg!(feature = "fido-support-mozilla") {
        (auth.flags, None)
    } else {
        (auth.flags & 0xc5, device_path)
    };
    let kind = match algorithm {
        KeyAlgorithm::Ed25519 => PrivateKeyKind::Ed25519Sk(Ed25519SkPrivateKey {
            flags: ed25519_flags,
            handle: auth.credential_id,
            reserved: vec![],
            pin,
            device_path,
        }),
        KeyAlgorithm::EcdsaP256 | KeyAlgorithm::EcdsaP384 => {
            PrivateKeyKind::EcdsaSk(EcdsaSkPrivateKey {
                // OpenSSH requires a touch by default, regardless of enrollment flags.
                flags: SSH_SK_USER_PRESENCE_REQD,
                handle: auth.credential_id,
                reserved: vec![],
                pin,
                device_path,
            })
        }
    };
    let private_key = PrivateKey {
        key_type: pubkey.key_type.clone(),
        kind,
        pubkey,
        magic: 0,
        comment: comment.to_owned(),
    };
    Ok(FIDOSSHKey {
        private_key,
        attestation,
    })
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
