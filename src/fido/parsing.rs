use crate::error::Error;

use crate::{
    ssh::{EcdsaPublicKey, Ed25519PublicKey, KeyType, KeyTypeKind, PublicKeyKind},
    PublicKey,
};

use std::collections::HashMap;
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
    /// Raw key bytes for Ed25519, or the uncompressed SEC1 point for ECDSA.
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

impl From<minicbor::decode::Error> for Error {
    fn from(error: minicbor::decode::Error) -> Self {
        Error::FidoError(super::Error::CborFormat(error.to_string()))
    }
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
    pub fn parse(mut auth_data: &[u8]) -> Result<Self, Error> {
        let mut read = |field: &str, buf: &mut [u8]| {
            auth_data.read_exact(buf).map_err(|_| {
                Error::FidoError(super::Error::CborFormat(format!("Could not read {field}")))
            })
        };
        let mut rpid_hash = [0; 32];
        let mut flags = [0; 1];
        let mut sign_count = [0; 4];
        let mut aaguid = [0; 16];
        let mut cred_id_len = [0; 2];

        read("RPID", &mut rpid_hash)?;
        read("flags", &mut flags)?;
        // The AT flag means an attested credential follows the signature counter.
        if flags[0] & 0x40 == 0 {
            return Err(Error::ParsingError);
        }
        read("sign count", &mut sign_count)?;
        read("AAGUID", &mut aaguid)?;
        read("credential length", &mut cred_id_len)?;
        let mut credential_id = vec![0; u16::from_be_bytes(cred_id_len) as usize];
        read("credential ID", &mut credential_id)?;

        // COSE labels can arrive in any order. Each field may appear only once.
        let mut decoder = Decoder::new(auth_data);
        let len = decoder.map()?.ok_or(Error::ParsingError)?;
        let mut key_type = None;
        let mut algorithm = None;
        let mut curve = None;
        let mut x = None;
        let mut y = None;
        for _ in 0..len {
            match decoder.i64()? {
                1 if key_type.is_none() => key_type = Some(decoder.i64()?),
                3 if algorithm.is_none() => algorithm = Some(decoder.i64()?),
                -1 if curve.is_none() => curve = Some(decoder.i64()?),
                -2 if x.is_none() => x = Some(decoder.bytes()?),
                -3 if y.is_none() => y = Some(decoder.bytes()?),
                _ => return Err(Error::ParsingError),
            }
        }

        let key_type = key_type.ok_or(Error::ParsingError)?;
        let algorithm = algorithm.ok_or(Error::ParsingError)?;
        let curve = curve.ok_or(Error::ParsingError)?;
        let x = x.ok_or(Error::ParsingError)?;
        // OKP stores a single byte string. EC2 splits the point into X and Y.
        let key = match (key_type, y) {
            (1, None) => x.to_vec(),
            (2, Some(y)) if x.len() == y.len() => [&[0x04], x, y].concat(),
            _ => return Err(Error::ParsingError),
        };

        Ok(AuthData {
            rpid_hash: rpid_hash.to_vec(),
            aaguid: aaguid.to_vec(),
            flags: flags[0],
            sign_count: u32::from_be_bytes(sign_count),
            credential_id,
            cose_key: CoseKey {
                key_type: key_type.into(),
                algorithm: algorithm.into(),
                key,
                parameters: HashMap::from([(-1, curve.to_string())]),
            },
        })
    }

    /// Get an SSH formatted public key for the given auth data. The plaintext application
    /// is needed to ensure the fingerprint is properly computed.
    pub fn ssh_public_key(&self, app: &str) -> Result<PublicKey, Error> {
        let cose = &self.cose_key;
        // COSE label -1 identifies the curve. Its meaning depends on the key type.
        let curve = cose.parameters.get(&-1).map(String::as_str);
        let name = match (cose.key_type, cose.algorithm, curve) {
            (2, -7, Some("1")) => "sk-ecdsa-sha2-nistp256@openssh.com",
            (2, -35, Some("2")) => "sk-ecdsa-sha2-nistp384@openssh.com",
            (1, -8, Some("6")) if cose.key.len() == 32 => "sk-ssh-ed25519@openssh.com",
            _ => return Err(Error::ParsingError),
        };
        let key_type = KeyType::from_name(name)?;
        let kind = if key_type.kind == KeyTypeKind::Ecdsa {
            PublicKeyKind::Ecdsa(EcdsaPublicKey::security_key(
                &key_type,
                cose.key.clone(),
                app.to_owned(),
            )?)
        } else {
            PublicKeyKind::Ed25519(Ed25519PublicKey {
                key: cose.key.clone(),
                sk_application: Some(app.to_owned()),
            })
        };

        Ok(PublicKey {
            key_type,
            kind,
            comment: None,
        })
    }
}
