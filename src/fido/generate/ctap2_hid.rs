use ctap_hid_fido2::{
    fidokey::make_credential::{CredentialSupportedKeyType, MakeCredentialArgsBuilder},
    verifier, Cfg, FidoKeyHid, HidParam,
};
use ring::digest;

use crate::{
    error::Error,
    fido::{
        generate::{private_key_kind, FIDOSSHKey, U2FAttestation, EDDSA, ES256},
        AuthData,
    },
    PrivateKey,
};

use crate::fido::Error as FidoError;

pub(super) fn generate_key(
    application: &str,
    comment: &str,
    pin: Option<String>,
    device_path: Option<String>,
    alg: i32,
) -> Result<FIDOSSHKey, Error> {
    let key_type = match alg {
        EDDSA => CredentialSupportedKeyType::Ed25519,
        ES256 => CredentialSupportedKeyType::Ecdsa256,
        // ctap-hid-fido2 doesn't support anything else
        _ => return Err(Error::Unsupported),
    };

    let device = if let Some(path) = &device_path {
        FidoKeyHid::new(&[HidParam::Path(path.to_string())], &Cfg::init())
    } else {
        let fido_devices: Vec<HidParam> = ctap_hid_fido2::get_fidokey_devices()
            .into_iter()
            .map(|x| x.param)
            .collect();
        FidoKeyHid::new(&fido_devices, &Cfg::init())
    };

    let challenge = verifier::create_challenge();
    let args = MakeCredentialArgsBuilder::new(&application, &challenge).key_type(key_type);

    let args = if let Some(pin) = &pin {
        args.pin(pin)
    } else {
        args.without_pin_and_uv()
    };

    let device = device.map_err(|e| Error::FidoError(FidoError::Unknown(e.to_string())))?;
    let att = device
        .make_credential_with_args(&args.build())
        .map_err(|e| Error::FidoError(FidoError::Unknown(e.to_string())))?;

    let mut ret = 0x0;
    if att.flags.user_present_result {
        ret = ret | 0x01;
    }
    if att.flags.user_verified_result {
        ret = ret | 0x04;
    }
    if att.flags.attested_credential_data_included {
        ret = ret | 0x40;
    }
    if att.flags.extension_data_included {
        ret = ret | 0x80;
    }

    let pubkey = AuthData::parse(&att.auth_data)?.ssh_public_key(application)?;
    let kind = private_key_kind(
        &pubkey,
        ret,
        att.credential_descriptor.id.clone(),
        pin,
        device_path,
    );

    let private_key = PrivateKey {
        key_type: pubkey.key_type.clone(),
        kind,
        pubkey,
        magic: 0x0,
        comment: comment.to_string(),
    };

    let intermediate = if att.attstmt_x5c.is_empty() {
        vec![]
    } else {
        att.attstmt_x5c[0].clone()
    };

    // Take a SHA256 of the challenge because that's what's part of
    // the signed data
    let challenge = digest::digest(&digest::SHA256, &challenge)
        .as_ref()
        .to_vec();

    let attestation = U2FAttestation {
        auth_data: att.auth_data,
        auth_data_sig: att.attstmt_sig,
        intermediate,
        challenge,
        alg: att.attstmt_alg,
    };

    let _ = attestation.verify()?;

    Ok(FIDOSSHKey {
        private_key,
        attestation,
    })
}
