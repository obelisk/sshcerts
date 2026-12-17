use std::fmt;
use std::path::Path;

use chrono::{Duration, Local, LocalResult, NaiveDate, NaiveDateTime, TimeZone};

use super::{KeyType, KeyTypeKind, PublicKey, PublicKeyKind, Reader};
use crate::error::Error;
use AllowedSignerParsingError as ParseError;

/// Errors in an OpenSSH allowed signers entry.
#[derive(Debug)]
pub enum AllowedSignerParsingError {
    /// Unmatched or missing double quotes
    InvalidQuotes,
    /// Missing principals field
    MissingPrincipals,
    /// Invalid principal list
    InvalidPrincipals,
    /// Public key data is missing
    MissingKey,
    /// Some option was specified twice
    DuplicateOptions(String),
    /// An option has invalid format
    InvalidOption(String),
    /// Invalid key
    InvalidKey,
    /// Invalid timestamp
    InvalidTimestamp,
    /// valid-before and valid-after are conflicting
    InvalidTimestamps,
    /// A line feed or NUL interrupted the entry
    UnexpectedEnd,
}

impl fmt::Display for AllowedSignerParsingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidQuotes => write!(f, "error parsing quotes"),
            Self::MissingPrincipals => write!(f, "missing principals"),
            Self::InvalidPrincipals => write!(f, "invalid principals"),
            Self::MissingKey => write!(f, "missing public key data"),
            Self::DuplicateOptions(name) => write!(f, "option {name} specified more than once"),
            Self::InvalidOption(name) => write!(f, "invalid option {name}"),
            Self::InvalidKey => write!(f, "invalid public key"),
            Self::InvalidTimestamp => write!(f, "invalid timestamp"),
            Self::InvalidTimestamps => {
                write!(f, "conflicting valid-before and valid-after options")
            }
            Self::UnexpectedEnd => write!(f, "unexpected line feed or NUL"),
        }
    }
}

/// One entry in an [OpenSSH allowed signers file](https://man.openbsd.org/ssh-keygen.1#ALLOWED_SIGNERS).
#[derive(Debug, PartialEq, Eq)]
pub struct AllowedSigner {
    /// Principal patterns, such as `user@example.com` or `*@example.com`.
    pub principals: Vec<String>,

    /// Indicates that this key is accepted as a CA.
    pub cert_authority: bool,

    /// Specifies a list of namespaces that are accepted for this key.
    pub namespaces: Option<Vec<String>>,

    /// UNIX timestamp at or after which the key is valid.
    pub valid_after: Option<i64>,

    /// UNIX timestamp at or before which the key is valid.
    pub valid_before: Option<i64>,

    /// Public key of the entry.
    pub key: PublicKey,
}

/// A collection of [`AllowedSigner`] entries, one per line.
#[derive(Debug, PartialEq, Eq)]
pub struct AllowedSigners(pub Vec<AllowedSigner>);

impl AllowedSigner {
    /// Parse one allowed signers line. Options form a single comma-separated field
    /// with double-quoted values. Timestamps must be after the Unix epoch.
    /// The key must be a plain public key, even for a certificate authority.
    /// Text after the key is ignored.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sshcerts::ssh::AllowedSigner;
    ///
    /// let signer = AllowedSigner::from_string(concat!(
    ///     r#"alice,bob cert-authority,namespaces="git,file" "#,
    ///     "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDO0VQD9TIdICZLWFWwtf7s8/aENve8twGTEmNV0myh5"
    /// )).unwrap();
    /// assert!(signer.cert_authority);
    /// assert_eq!(signer.principals, ["alice", "bob"]);
    /// ```
    pub fn from_string(s: &str) -> crate::Result<Self> {
        Self::parse(s.trim_matches(WHITESPACE)).map_err(Error::InvalidAllowedSigner)
    }

    fn parse(line: &str) -> Result<Self, ParseError> {
        if line.is_empty() || line.starts_with('#') {
            return Err(ParseError::MissingPrincipals);
        }
        if line.contains(['\n', '\0']) {
            return Err(ParseError::UnexpectedEnd);
        }

        let (principals, rest) = parse_principals(line)?;
        let rest = rest.trim_start_matches(WHITESPACE);

        // OpenSSH tries a key first, then allows one options field before the key.
        let (options, key) = match parse_key(rest) {
            Some(key) => ("", key),
            None => {
                let (options, rest) = split_options(rest).ok_or(ParseError::InvalidQuotes)?;
                if rest.is_empty() {
                    return Err(ParseError::MissingKey);
                }
                (options, parse_key(rest).ok_or(ParseError::InvalidKey)?)
            }
        };

        let mut signer = Self {
            principals,
            cert_authority: false,
            namespaces: None,
            valid_after: None,
            valid_before: None,
            key,
        };
        signer.parse_options(options)?;
        signer.validate()?;
        Ok(signer)
    }

    fn parse_options(&mut self, mut options: &str) -> Result<(), ParseError> {
        while !options.is_empty() {
            let (name, rest) = split_before(options, |c| matches!(c, '=' | ','));
            let name = name.to_ascii_lowercase();
            let (value, rest) = match rest.strip_prefix('=') {
                Some(quoted) => {
                    let (value, rest) = split_quoted(quoted)?;
                    (Some(value), rest)
                }
                None => (None, rest),
            };

            self.apply_option(&name, value.as_deref())?;

            if rest.is_empty() {
                break;
            }
            options = rest
                .strip_prefix(',')
                .filter(|s| !s.is_empty())
                .ok_or(ParseError::InvalidOption(name))?;
        }
        Ok(())
    }

    fn apply_option(&mut self, name: &str, value: Option<&str>) -> Result<(), ParseError> {
        match (name, value) {
            // OpenSSH skips empty options between commas.
            ("", None) => {}
            ("cert-authority", None) => self.cert_authority = true,
            ("namespaces", Some(value)) => {
                if self.namespaces.is_some() {
                    return Err(ParseError::DuplicateOptions(name.to_owned()));
                }
                self.namespaces = Some(patterns(value));
            }
            ("valid-after" | "valid-before", Some(value)) => {
                let timestamp = if name == "valid-after" {
                    &mut self.valid_after
                } else {
                    &mut self.valid_before
                };
                if timestamp.is_some() {
                    return Err(ParseError::DuplicateOptions(name.to_owned()));
                }
                *timestamp = Some(parse_timestamp(value).ok_or(ParseError::InvalidTimestamp)?);
            }
            _ => return Err(ParseError::InvalidOption(name.to_owned())),
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), ParseError> {
        if self.principals.iter().all(String::is_empty) {
            return Err(ParseError::InvalidPrincipals);
        }
        if !valid_key(&self.key) {
            return Err(ParseError::InvalidKey);
        }
        if let (Some(after), Some(before)) = (self.valid_after, self.valid_before) {
            if after >= before {
                return Err(ParseError::InvalidTimestamps);
            }
        }
        Ok(())
    }
}

impl fmt::Display for AllowedSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut output = String::new();

        output.push_str(&self.principals.join(","));

        if self.cert_authority {
            output.push_str(" cert-authority");
        }

        if let Some(ref namespaces) = self.namespaces {
            output.push_str(&format!(" namespaces={}", namespaces.join(",")));
        }

        if let Some(ref valid_after) = self.valid_after {
            output.push_str(&format!(" valid-after={}", valid_after));
        }

        if let Some(ref valid_before) = self.valid_before {
            output.push_str(&format!(" valid-before={}", valid_before));
        }

        output.push_str(&format!(" {}", self.key));

        write!(f, "{}", output)
    }
}

impl AllowedSigners {
    /// Read an allowed signers file.
    pub fn from_path<P: AsRef<Path>>(path: P) -> crate::Result<Self> {
        Self::from_string(&std::fs::read_to_string(path)?)
    }

    /// Parse a file, skipping blank lines and comments. Errors use one-based line numbers.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sshcerts::ssh::AllowedSigners;
    ///
    /// let signers = AllowedSigners::from_string(concat!(
    ///     "# Release signers\n",
    ///     "alice ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDO0VQD9TIdICZLWFWwtf7s8/aENve8twGTEmNV0myh5\n",
    /// )).unwrap();
    /// assert_eq!(signers.0[0].principals, ["alice"]);
    /// ```
    pub fn from_string(s: &str) -> crate::Result<Self> {
        let mut signers = Vec::new();
        for (index, line) in s.lines().enumerate() {
            let line = line.trim_matches(WHITESPACE);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let signer = AllowedSigner::parse(line)
                .map_err(|e| Error::InvalidAllowedSigners(e, index + 1))?;
            signers.push(signer);
        }
        Ok(Self(signers))
    }
}

/// OpenSSH's WHITESPACE (misc.h)
const WHITESPACE: [char; 4] = [' ', '\t', '\r', '\n'];

/// Keep the delimiter at the start of the remainder so the caller can decide how to parse it.
fn split_before(s: &str, delimiter: impl Fn(char) -> bool) -> (&str, &str) {
    s.split_at(s.find(delimiter).unwrap_or(s.len()))
}

/// OpenSSH allows a quoted suffix in the first field. Its closing quote ends the field.
fn parse_principals(line: &str) -> Result<(Vec<String>, &str), ParseError> {
    let (prefix, rest) = split_before(line, |c| WHITESPACE.contains(&c) || c == '"');
    let Some(quoted) = rest.strip_prefix('"') else {
        return Ok((patterns(prefix), rest));
    };

    let (suffix, rest) = quoted.split_once('"').ok_or(ParseError::InvalidQuotes)?;
    let principals = patterns(&format!("{prefix}{suffix}"));
    Ok((principals, rest))
}

// OpenSSH's match_pattern_list() visits empty patterns between commas, but a final
// comma only terminates the previous pattern.
fn patterns(s: &str) -> Vec<String> {
    s.split_terminator(',').map(String::from).collect()
}

/// Read exactly one "keytype base64" pair. Anything after it is a comment.
fn parse_key(s: &str) -> Option<PublicKey> {
    let mut fields = s.split([' ', '\t']).filter(|f| !f.is_empty());
    let key_type = KeyType::from_name(fields.next()?).ok()?;
    let data = fields.next()?;
    // OpenSSH requires complete, padded base64 groups.
    if key_type.is_cert || data.len() % 4 != 0 {
        return None;
    }

    let blob = base64::decode(data).ok()?;
    let mut reader = Reader::new(&blob);
    let name = reader.read_string().ok()?;
    let key = PublicKey::from_reader(&name, &mut reader).ok()?;
    // RSA signature algorithm names can differ, but the underlying key type
    // must agree and the whole blob must belong to this key.
    (key_type.plain == key.key_type.plain && reader.get_offset() == blob.len()).then_some(key)
}

// Check the shape of the plain key. PublicKey::from_reader also handles keys embedded in certificates.
fn valid_key(key: &PublicKey) -> bool {
    let kt = &key.key_type;
    if kt.is_cert {
        return false;
    }
    let valid_application = |app: &Option<String>| match app {
        Some(app) => kt.is_sk && !app.contains('\0'),
        None => !kt.is_sk,
    };
    match (&kt.kind, &key.kind) {
        (KeyTypeKind::Ed25519, PublicKeyKind::Ed25519(k)) => {
            k.key.len() == 32 && valid_application(&k.sk_application)
        }
        (KeyTypeKind::Ecdsa, PublicKeyKind::Ecdsa(k)) => {
            // OpenSSH only accepts uncompressed points on the named curve.
            kt.name.contains(k.curve.identifier)
                && k.key.first() == Some(&4)
                && k.key.len() == 1 + 2 * key.bits().div_ceil(8)
                && valid_application(&k.sk_application)
        }
        (KeyTypeKind::Rsa, PublicKeyKind::Rsa(k)) => {
            // OpenSSH requires a modulus of at least 1024 bits.
            let Some(&first) = k.n.first() else {
                return false;
            };
            !k.e.is_empty() && first != 0 && key.bits() - first.leading_zeros() as usize >= 1024
        }
        _ => false,
    }
}

/// Split the options field off the front of `s`. It ends at the first space or tab outside double
/// quotes, and `\"` never opens or closes a quote. Returns None if a quote is left open.
/// Port of OpenSSH's sshkey_advance_past_options() (authfile.c).
fn split_options(s: &str) -> Option<(&str, &str)> {
    let mut quoted = false;
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            ' ' | '\t' if !quoted => return Some(s.split_at(i)),
            '\\' if chars.as_str().starts_with('"') => {
                chars.next();
            }
            '"' => quoted = !quoted,
            _ => {}
        }
    }
    (!quoted).then_some((s, ""))
}

/// Split a double-quoted value off the front of `s`. Inside it, `\"` is a literal quote.
/// Port of OpenSSH's opt_dequote() (misc.c).
fn split_quoted(s: &str) -> Result<(String, &str), ParseError> {
    let mut chars = s
        .strip_prefix('"')
        .ok_or(ParseError::InvalidQuotes)?
        .chars();
    let mut value = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Ok((value, chars.as_str())),
            '\\' if chars.as_str().starts_with('"') => {
                chars.next();
                value.push('"');
            }
            _ => value.push(c),
        }
    }
    Err(ParseError::InvalidQuotes)
}

/// Parse a `YYYYMMDD[HHMM[SS]][Z|UTC]` timestamp (suffix case-insensitive) into a UNIX timestamp.
/// Unsuffixed times are local. OpenSSH uses zero for an unset bound and stores
/// times as unsigned seconds, so a pre-epoch expiry could become a future date.
fn parse_timestamp(s: &str) -> Option<i64> {
    let s = s.to_ascii_lowercase();
    let (s, is_utc) = match s.strip_suffix('z').or_else(|| s.strip_suffix("utc")) {
        Some(s) => (s, true),
        None => (s.as_str(), false),
    };
    if !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let datetime = match s.len() {
        8 => NaiveDate::parse_from_str(s, "%Y%m%d")
            .ok()?
            .and_hms_opt(0, 0, 0)?,
        12 => NaiveDateTime::parse_from_str(s, "%Y%m%d%H%M").ok()?,
        14 => NaiveDateTime::parse_from_str(s, "%Y%m%d%H%M%S").ok()?,
        _ => return None,
    };

    let timestamp = if is_utc {
        datetime.and_utc().timestamp()
    } else {
        // Use the earlier instant in a DST overlap and the pre-gap offset for a skipped time.
        match datetime.and_local_timezone(Local) {
            LocalResult::Single(dt) => dt.timestamp(),
            LocalResult::Ambiguous(a, b) => a.timestamp().min(b.timestamp()),
            LocalResult::None => {
                let before = Local.offset_from_utc_datetime(&(datetime - Duration::days(1)));
                datetime.and_utc().timestamp() - i64::from(before.local_minus_utc())
            }
        }
    };

    // Chrono stores :60 in the fraction of :59. OpenSSH carries it into the next minute.
    let timestamp = timestamp + i64::from(s.len() == 14 && s.ends_with("60"));
    (timestamp > 0).then_some(timestamp)
}
