use super::{KeyAlgorithm, U2FAttestation};
use crate::{
    error::Error,
    fido::{backend_error, status_channel, Error as FidoError},
};

use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};

use authenticator::{
    authenticatorservice::{AuthenticatorService, RegisterArgs},
    ctap2::attestation::AttestationStatement,
    ctap2::server::{
        AuthenticationExtensionsClientInputs, PublicKeyCredentialParameters,
        PublicKeyCredentialUserEntity, RelyingParty, ResidentKeyRequirement,
        UserVerificationRequirement,
    },
    statecallback::StateCallback,
    Pin,
};
use std::sync::mpsc::channel;

pub(super) fn make_credential(
    application: &str,
    pin: Option<&str>,
    _device_path: Option<&str>,
    algorithm: KeyAlgorithm,
) -> Result<U2FAttestation, Error> {
    let mut manager = AuthenticatorService::new().map_err(backend_error)?;
    manager.add_u2f_usb_hid_platform_transports();

    // The authenticator signs its data together with the hash of this challenge.
    let mut client_data = [0u8; 32];
    SystemRandom::new()
        .fill(&mut client_data)
        .map_err(|_| Error::SigningError)?;
    let client_data_digest = digest::digest(&digest::SHA256, &client_data);
    let mut client_data_hash = [0u8; 32];
    client_data_hash.copy_from_slice(client_data_digest.as_ref());

    let origin = application.to_string();
    let ctap_args = RegisterArgs {
        client_data_hash,
        relying_party: RelyingParty {
            id: origin.clone(),
            name: None,
        },
        origin,
        user: PublicKeyCredentialUserEntity {
            id: application.as_bytes().to_vec(),
            name: Some(application.to_string()),
            display_name: None,
        },
        pub_cred_params: vec![PublicKeyCredentialParameters::try_from(algorithm as i32)
            .map_err(|_| Error::Unsupported)?],
        exclude_list: vec![],
        user_verification_req: UserVerificationRequirement::Discouraged,
        resident_key_req: ResidentKeyRequirement::Discouraged,
        extensions: AuthenticationExtensionsClientInputs::default(),
        pin: pin.map(Pin::new),
        use_ctap1_fallback: false,
    };

    let (status_tx, error_rx) = status_channel();
    let (register_tx, register_rx) = channel();
    let callback = StateCallback::new(Box::new(move |rv| {
        let _ = register_tx.send(rv);
    }));

    manager
        .register(15_000, ctap_args, status_tx, callback)
        .map_err(backend_error)?;

    let attestation = match register_rx.recv().map_err(backend_error)? {
        Ok(registration) => registration.att_obj,
        Err(e) => {
            // The transport can keep the status channel open after failure.
            // Release it before waiting for the last PIN error.
            drop(manager);
            let error = error_rx
                .recv()
                .unwrap_or_else(|_| FidoError::Unknown(e.to_string()));
            return Err(Error::FidoError(error));
        }
    };

    let AttestationStatement::Packed(packed) = attestation.att_stmt else {
        return Err(backend_error("Wrong attestation format"));
    };
    let intermediate = packed
        .attestation_cert
        .into_iter()
        .next()
        .ok_or(Error::ParsingError)?;

    Ok(U2FAttestation {
        auth_data: attestation.auth_data.to_vec(),
        auth_data_sig: packed.sig.0,
        intermediate: intermediate.0,
        challenge: client_data_hash.into(),
        alg: packed.alg as i32,
    })
}
