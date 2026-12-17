use crate::fido::open_device;
use crate::ssh::PrivateKeyKind;
use crate::utils::format_signature_for_ssh;
use crate::PrivateKey;

use ctap_hid_fido2::fidokey::GetAssertionArgsBuilder;

/// Sign data with a SK type private key
pub fn sign_with_private_key(private_key: &PrivateKey, challenge: &[u8]) -> Option<Vec<u8>> {
    let (handle, pin, device_path) = match &private_key.kind {
        PrivateKeyKind::EcdsaSk(key) => (&key.handle, &key.pin, &key.device_path),
        PrivateKeyKind::Ed25519Sk(key) => (&key.handle, &key.pin, &key.device_path),
        _ => return None,
    };
    let sk_application = private_key.pubkey.sk_application()?;
    let device = open_device(device_path.as_deref()).ok()?;

    let args = GetAssertionArgsBuilder::new(sk_application, challenge).credential_id(handle);

    let args = if let Some(pin) = pin {
        args.pin(pin)
    } else {
        args.without_pin_and_uv()
    };

    let mut assertions = device.get_assertion_with_args(&args.build()).ok()?;
    let assertion = assertions.pop()?;
    let mut signature = format_signature_for_ssh(&private_key.pubkey, &assertion.signature)?;
    // The signed flags and counter follow the 32-byte RP ID hash.
    // Rebuilding the flags with ctap-hid-fido2 loses bits it doesn't expose.
    signature.extend_from_slice(assertion.auth_data.get(32..37)?);
    Some(signature)
}
