use ctap_hid_fido2::{
    fidokey::make_credential::{CredentialSupportedKeyType, MakeCredentialArgsBuilder},
    verifier,
};
use ring::digest;

use super::{KeyAlgorithm, U2FAttestation};
use crate::{
    error::Error,
    fido::{backend_error, open_device},
};

pub(super) fn make_credential(
    application: &str,
    pin: Option<&str>,
    device_path: Option<&str>,
    algorithm: KeyAlgorithm,
) -> Result<U2FAttestation, Error> {
    let key_type = match algorithm {
        KeyAlgorithm::Ed25519 => CredentialSupportedKeyType::Ed25519,
        KeyAlgorithm::EcdsaP256 => CredentialSupportedKeyType::Ecdsa256,
        // ctap-hid-fido2 does not expose ES384 in its enrollment API.
        KeyAlgorithm::EcdsaP384 => return Err(Error::Unsupported),
    };
    let device = open_device(device_path)?;

    let challenge = verifier::create_challenge();
    let args = MakeCredentialArgsBuilder::new(application, &challenge).key_type(key_type);

    let args = if let Some(pin) = pin {
        args.pin(pin)
    } else {
        args.without_pin_and_uv()
    };

    let att = device
        .make_credential_with_args(&args.build())
        .map_err(backend_error)?;

    let intermediate = att
        .attstmt_x5c
        .into_iter()
        .next()
        .ok_or(Error::ParsingError)?;

    // The authenticator signs the hash of the challenge with the credential data.
    let challenge = digest::digest(&digest::SHA256, &challenge)
        .as_ref()
        .to_vec();

    Ok(U2FAttestation {
        auth_data: att.auth_data,
        auth_data_sig: att.attstmt_sig,
        intermediate,
        challenge,
        alg: att.attstmt_alg,
    })
}
