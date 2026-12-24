use crate::fido::status_channel;
use crate::ssh::PrivateKeyKind;
use crate::utils::format_signature_for_ssh;
use crate::PrivateKey;

use ring::digest;

use authenticator::{
    authenticatorservice::{AuthenticatorService, SignArgs},
    ctap2::server::*,
    statecallback::StateCallback,
    Pin,
};
use std::sync::mpsc::channel;

fn sign_args(private_key: &PrivateKey, challenge: &[u8]) -> Option<SignArgs> {
    let (handle, pin) = match &private_key.kind {
        PrivateKeyKind::EcdsaSk(key) => (&key.handle, key.pin.as_deref()),
        PrivateKeyKind::Ed25519Sk(key) => (&key.handle, key.pin.as_deref()),
        _ => return None,
    };
    let sk_application = private_key.pubkey.sk_application()?;

    let allow_list = vec![PublicKeyCredentialDescriptor {
        id: handle.clone(),
        transports: vec![Transport::USB],
    }];

    let client_data_hash = digest::digest(&digest::SHA256, challenge)
        .as_ref()
        .try_into()
        .ok()?;

    Some(SignArgs {
        client_data_hash,
        origin: String::new(),
        relying_party_id: sk_application.to_owned(),
        allow_list,
        extensions: AuthenticationExtensionsClientInputs::default(),
        pin: pin.map(Pin::new),
        user_presence_req: true,
        use_ctap1_fallback: false,
        // The library skips the PIN when user verification is discouraged.
        user_verification_req: match pin {
            Some(_) => UserVerificationRequirement::Required,
            None => UserVerificationRequirement::Discouraged,
        },
    })
}

/// Sign data with a SK type private key
pub fn sign_with_private_key(private_key: &PrivateKey, challenge: &[u8]) -> Option<Vec<u8>> {
    let ctap_args = sign_args(private_key, challenge)?;

    let mut manager = AuthenticatorService::new().ok()?;
    manager.add_u2f_usb_hid_platform_transports();

    let (status_tx, _) = status_channel();
    let (sign_tx, sign_rx) = channel();
    let callback = StateCallback::new(Box::new(move |rv| {
        let _ = sign_tx.send(rv);
    }));

    manager.sign(15_000, ctap_args, status_tx, callback).ok()?;
    let sign_result = sign_rx.recv().ok()?;
    let assertion = sign_result.ok()?.assertion;

    let mut signature = format_signature_for_ssh(&private_key.pubkey, &assertion.signature)?;
    signature.push(assertion.auth_data.flags.bits());
    signature.extend_from_slice(&assertion.auth_data.counter.to_be_bytes());
    Some(signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_verification_is_required_only_with_a_pin() {
        let mut key =
            PrivateKey::from_string(include_str!("../../../tests/keys/sk/ed25519")).unwrap();
        let args = sign_args(&key, b"challenge").unwrap();
        assert_eq!(
            args.user_verification_req,
            UserVerificationRequirement::Discouraged
        );

        key.set_pin("1234");
        let args = sign_args(&key, b"challenge").unwrap();
        assert_eq!(
            args.user_verification_req,
            UserVerificationRequirement::Required
        );
    }
}
