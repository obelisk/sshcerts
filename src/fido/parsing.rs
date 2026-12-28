use crate::error::Error;

use crate::{
    ssh::{Curve, EcdsaPublicKey, Ed25519PublicKey, KeyType, PublicKeyKind},
    PublicKey,
};

use std::collections::HashMap;
use std::io::Cursor;
use std::io::Read;

use minicbor::Decoder;

/// A struct used to hold data about the key we are extracting from the authentication
/// data
#[derive(Debug, Default, Clone)]
pub struct CoseKey {
    /// The COSE key type
    pub key_type: i128,
    /// The COSE key algorithm
    pub algorithm: i128,
    /// The key value
    pub key: Vec<u8>,
    /// Any extra parameters
    pub parameters: HashMap<i128, String>,
}

/// A parsed representation of the authentication data provided by a FIDO/U2F
/// token at key generation
#[derive(Debug, Clone)]
pub struct AuthData {
    /// A hash of the RPID (in our use case, sk_application)
    pub rpid_hash: Vec<u8>,
    /// Flags
    pub flags: u8,
    /// Sign Count
    pub sign_count: u32,
    /// An identifier that is unique to the type of authentictor used.
    pub aaguid: Vec<u8>,
    /// Credential ID
    pub credential_id: Vec<u8>,
    /// COSE Key
    pub cose_key: CoseKey,
}

fn read_integer(decoder: &mut Decoder<'_>) -> Result<i128, Error> {
    let t = decoder.datatype().map_err(|_| Error::ParsingError)?;
    let v = match t {
        minicbor::data::Type::U8 => decoder.u8().map_err(|_| Error::ParsingError)? as i128,
        minicbor::data::Type::U16 => decoder.u16().map_err(|_| Error::ParsingError)? as i128,
        minicbor::data::Type::U32 => decoder.u32().map_err(|_| Error::ParsingError)? as i128,
        minicbor::data::Type::U64 => decoder.u64().map_err(|_| Error::ParsingError)? as i128,
        minicbor::data::Type::I8 => decoder.i8().map_err(|_| Error::ParsingError)? as i128,
        minicbor::data::Type::I16 => decoder.i16().map_err(|_| Error::ParsingError)? as i128,
        minicbor::data::Type::I32 => decoder.i32().map_err(|_| Error::ParsingError)? as i128,
        minicbor::data::Type::I64 => decoder.i64().map_err(|_| Error::ParsingError)? as i128,
        _ => return Err(Error::ParsingError),
    };

    Ok(v)
}

impl AuthData {
    /// See if it user was present (physically tapped the key) was confirmed when the AuthData was generated
    pub fn user_presence(&self) -> bool {
        self.flags & 0x1 > 0
    }

    /// See if the user was verified when the AuthData was generated
    pub fn user_verification(&self) -> bool {
        self.flags & 0x4 > 0
    }

    /// Parse an attestation statement to extract the encoded information
    pub fn parse(auth_data_raw: &[u8]) -> Result<Self, Error> {
        let mut auth_data = Cursor::new(auth_data_raw);

        // RPID Hash
        let mut rpid_hash = [0; 32];
        if auth_data.read_exact(&mut rpid_hash).is_err() {
            return Err(Error::FidoError(super::Error::CborFormat(
                "Could not read RPID".to_owned(),
            )));
        }

        // Flags
        let mut flags = [0; 1];
        if auth_data.read_exact(&mut flags).is_err() {
            return Err(Error::FidoError(super::Error::CborFormat(
                "Could not read flags".to_owned(),
            )));
        }
        let credential_data_included = matches!(flags[0] & 0x40, 0x40);

        // Sign Count
        let mut sign_count = [0; 4];
        if auth_data.read_exact(&mut sign_count).is_err() {
            return Err(Error::FidoError(super::Error::CborFormat(
                "Could not read sign count".to_owned(),
            )));
        }

        // AAGUID
        let mut aaguid = [0; 16];
        if auth_data.read_exact(&mut aaguid).is_err() {
            return Err(Error::FidoError(super::Error::CborFormat(
                "Could not read AAGUID".to_owned(),
            )));
        }

        // Credential ID Length
        let mut cred_id_len = [0; 2];
        if auth_data.read_exact(&mut cred_id_len).is_err() {
            return Err(Error::FidoError(super::Error::CborFormat(
                "Could not read credential length".to_owned(),
            )));
        }
        let cred_id_len = u16::from_be_bytes(cred_id_len) as usize;

        // Credential ID
        let mut credential_id = vec![0; cred_id_len];
        if auth_data.read_exact(&mut credential_id).is_err() {
            return Err(Error::FidoError(super::Error::CborFormat(
                "Could not read credential ID".to_owned(),
            )));
        }
        // Start decoding CBOR objects from after where we got with the cursor
        let cose_key = if credential_data_included {
            // Create a new decoder for the COSE data
            let mut decoder = Decoder::new(&auth_data_raw[auth_data.position() as usize..]);

            // We only deal with maps of definite length
            let len = match decoder.map() {
                Ok(Some(len)) => len,
                _ => {
                    return Err(Error::FidoError(super::Error::CborFormat(
                        "Refusing to read indefinite map".to_owned(),
                    )))
                }
            };
            // Do not support maps with over 128 entries. This should be more than enough
            // for this usecase.
            if len > 256 {
                return Err(Error::FidoError(super::Error::CborFormat(
                    "Map is too long".to_owned(),
                )));
            }

            let mut parsed_key = CoseKey::default();
            let mut idx = 0;

            // Multiply by two because maps have two entries per element
            while idx < len * 2 {
                let key = read_integer(&mut decoder)?;
                match key {
                    -1 => {
                        let value = read_integer(&mut decoder).map_err(|_| {
                            Error::FidoError(super::Error::CborFormat(
                                "Could not read integer for key -1 (parameters)".to_owned(),
                            ))
                        })?;
                        parsed_key.parameters.insert(key, value.to_string());
                    }
                    1 => {
                        parsed_key.key_type = read_integer(&mut decoder).map_err(|e| {
                            Error::FidoError(super::Error::CborFormat(format!(
                                "Could not read integer for key 1 (key_type): {e}"
                            )))
                        })?
                    }
                    3 => {
                        parsed_key.algorithm = read_integer(&mut decoder).map_err(|_| {
                            Error::FidoError(super::Error::CborFormat(
                                "Could not read integer for key 3 (algorithm)".to_owned(),
                            ))
                        })?
                    }
                    -2 | -3 => {
                        let value = decoder.bytes().map_err(|_| {
                            Error::FidoError(super::Error::CborFormat(format!(
                                "Could not read bytes for COSE parameter {key}"
                            )))
                        })?;
                        // ECDSA keys have both X (-2) and Y (-3) so we need to keep both
                        parsed_key.key.extend(value);
                    }
                    x => decoder.undefined().map_err(|e| {
                        Error::FidoError(super::Error::CborFormat(format!(
                            "We got something else {x} and threw error {e}"
                        )))
                    })?,
                };
                idx += 2;
            }
            Some(parsed_key)
        } else {
            None
        };

        let cose_key = cose_key.ok_or(Error::ParsingError)?;

        Ok(AuthData {
            rpid_hash: rpid_hash.to_vec(),
            aaguid: aaguid.to_vec(),
            flags: flags[0],
            sign_count: u32::from_be_bytes(sign_count),
            credential_id,
            cose_key,
        })
    }

    /// Get an SSH formatted public key for the given auth data. The plaintext application
    /// is needed to ensure the fingerprint is properly computed.
    pub fn ssh_public_key(&self, app: &str) -> Result<PublicKey, Error> {
        const ES256: i128 = super::ES256 as i128;
        const ES384: i128 = super::ES384 as i128;
        const EDDSA: i128 = super::EDDSA as i128;

        // SSH prefixes uncompressed ECDSA points with 0x04.
        let (kind, name) = match self.cose_key.algorithm {
            ES256 => (
                PublicKeyKind::Ecdsa(EcdsaPublicKey {
                    curve: Curve::from_identifier("nistp256")?,
                    key: [&[0x04], self.cose_key.key.as_slice()].concat(),
                    sk_application: Some(app.to_owned()),
                }),
                "sk-ecdsa-sha2-nistp256@openssh.com",
            ),
            ES384 => (
                PublicKeyKind::Ecdsa(EcdsaPublicKey {
                    curve: Curve::from_identifier("nistp384")?,
                    key: [&[0x04], self.cose_key.key.as_slice()].concat(),
                    sk_application: Some(app.to_owned()),
                }),
                "sk-ecdsa-sha2-nistp384@openssh.com",
            ),
            EDDSA => (
                PublicKeyKind::Ed25519(Ed25519PublicKey {
                    key: self.cose_key.key.clone(),
                    sk_application: Some(app.to_owned()),
                }),
                "sk-ssh-ed25519@openssh.com",
            ),
            _ => return Err(Error::ParsingError),
        };

        Ok(PublicKey {
            key_type: KeyType::from_name(name)?,
            kind,
            comment: None,
        })
    }
}
