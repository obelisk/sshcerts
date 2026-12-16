use sshcerts::error::Error;
use sshcerts::ssh::{AllowedSigner, AllowedSignerParsingError};
use sshcerts::PublicKey;

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDO0VQD9TIdICZLWFWwtf7s8/aENve8twGTEmNV0myh5";

fn signer(principals: &[&str]) -> AllowedSigner {
    AllowedSigner {
        principals: principals.iter().map(|p| p.to_string()).collect(),
        cert_authority: false,
        namespaces: None,
        valid_after: None,
        valid_before: None,
        key: PublicKey::from_string(KEY).unwrap(),
    }
}

#[test]
fn parse_allowed_signer() {
    let line = format!(
        r#"alice,bob cert-authority,namespaces="git,file",valid-after="20240101Z",valid-before="20240505123045Z" {KEY} comment"#
    );
    let parsed = AllowedSigner::from_string(&line).unwrap();
    assert_eq!(
        parsed,
        AllowedSigner {
            cert_authority: true,
            namespaces: Some(vec!["git".into(), "file".into()]),
            valid_after: Some(1704067200),
            valid_before: Some(1714912245),
            ..signer(&["alice", "bob"])
        }
    );
    assert_eq!(parsed.key.comment, None);
    assert_eq!(AllowedSigner::from_string(&parsed.to_line().unwrap()).unwrap(), parsed);
}

#[test]
fn parse_quoted_fields_and_comments() {
    for (line, expected) in [
        (format!("alice {KEY}"), signer(&["alice"])),
        (
            format!(r#""alice smith,bob" {KEY} # "comment"#),
            signer(&["alice smith", "bob"]),
        ),
        // OpenSSH's strdelimw() lets a quoted section start inside the field.
        (format!(r#"a"b c" {KEY}"#), signer(&["ab c"])),
        (
            format!(
                "alice \t ,,CERT-AUTHORITY,,Namespaces=\"git,,#a b,c\\\"d\"\t{}",
                KEY.replace(' ', "\t")
            ),
            AllowedSigner {
                cert_authority: true,
                namespaces: Some(vec!["git".into(), "#a b".into(), "c\"d".into()]),
                ..signer(&["alice"])
            },
        ),
        (
            format!(r#"alice namespaces="" {KEY}"#),
            AllowedSigner {
                namespaces: Some(vec![]),
                ..signer(&["alice"])
            },
        ),
    ] {
        assert_eq!(
            AllowedSigner::from_string(&line).unwrap(),
            expected,
            "{line}"
        );
        assert_eq!(AllowedSigner::from_string(&expected.to_line().unwrap()).unwrap(), expected);
    }
}

#[test]
fn reject_invalid_entries() {
    let data = KEY.strip_prefix("ssh-ed25519 ").unwrap();
    let cert = include_str!("certs/ed25519_signed_by_ed25519-cert.pub");
    for line in [
        String::new(),
        format!("# alice {KEY}"),
        format!("\"a b {KEY}"),
        format!("alice,,bob {KEY}"),
        format!("alice {KEY}\nbob {KEY}"),
        format!("a\0b {KEY}"),
        "alice cert-authority".into(),
        format!("alice ecdsa-sha2-nistp384 {data}"),
        format!("alice \"ssh-ed25519\" {data}"),
        format!("alice ssh-ed25519 \"{data}\""),
        format!("alice ssh-ed25519\u{a0}{data} comment"),
        format!("alice {cert}"),
    ] {
        assert!(AllowedSigner::from_string(&line).is_err(), "{line:?}");
    }
}

#[test]
fn reject_invalid_options() {
    let parse = |options: &str| AllowedSigner::from_string(&format!("alice {options} {KEY}"));
    for options in [
        r#"cert-authority namespaces="git""#,
        r#"cert-authority="x""#,
        "cert-authority,",
        r#"namespaceé="git""#,
        "namespaces=git",
        r#"namespaces="git"#,
        r#"namespaces="git"x"#,
    ] {
        assert!(parse(options).is_err(), "{options}");
    }

    for options in [
        r#"namespaces="git",namespaces="file""#,
        r#"valid-after="20240101Z",VALID-AFTER="20240102Z""#,
    ] {
        assert!(
            matches!(
                parse(options),
                Err(Error::InvalidAllowedSigner(AllowedSignerParsingError::DuplicateOptions(_)))
            ),
            "{options}"
        );
    }
    assert!(matches!(
        parse(r#"valid-before="20240505",valid-after="20240505""#),
        Err(Error::InvalidAllowedSigner(AllowedSignerParsingError::InvalidTimestamps))
    ));
}

#[test]
fn parse_validity_times() {
    let parse = |time: &str| {
        AllowedSigner::from_string(&format!(r#"alice valid-after="{time}" {KEY}"#))
            .map(|signer| signer.valid_after.unwrap())
    };

    // With no suffix the result depends on the local time zone.
    for time in ["20000101", "200001011223", "20000101122345"] {
        assert!(parse(time).is_ok(), "{time}");
    }

    for (time, expected) in [
        ("20000101Z", 946684800),
        ("200001011223z", 946729380),
        ("20000101122345UTC", 946729425),
        ("20000101utc", 946684800),
    ] {
        assert_eq!(parse(time).unwrap(), expected, "{time}");
    }

    for time in [
        "20001301",
        "20000199",
        "200001019900",
        "20000101000099",
        "2000010",
        "20000101ZZ",
        "20000101PDT",
        "19700101Z",
        "19691231Z",
    ] {
        assert!(parse(time).is_err(), "{time}");
    }
}

fn namespaces(namespaces: &[&str]) -> Option<Vec<String>> {
    Some(namespaces.iter().map(|n| n.to_string()).collect())
}

#[test]
fn write_allowed_signer() {
    let rsa = PublicKey::from_string(include_str!("keys/public/rsa-sha2-512-4096.pub")).unwrap();
    for (allowed_signer, expected) in [
        // Options are comma-separated with quoted values, and timestamps are written in full in UTC
        (
            AllowedSigner {
                cert_authority: true,
                namespaces: namespaces(&["git", "file"]),
                valid_after: Some(1),
                valid_before: Some(1714912245),
                ..signer(&["mitchell@confurious.io"])
            },
            format!("mitchell@confurious.io cert-authority,namespaces=\"git,file\",valid-after=\"19700101000001Z\",valid-before=\"20240505123045Z\" {KEY}"),
        ),
        // Principals are quoted when they contain a space, tab, CR or '#', or start with whitespace,
        // which AllowedSigners would trim
        (signer(&["mitchell confurious"]), format!("\"mitchell confurious\" {KEY}")),
        (signer(&["a\tb"]), format!("\"a\tb\" {KEY}")),
        (signer(&["a\rb"]), format!("\"a\rb\" {KEY}")),
        (signer(&["mitchell#confurious", "thanh"]), format!("\"mitchell#confurious,thanh\" {KEY}")),
        (signer(&["\u{a0}a"]), format!("\"\u{a0}a\" {KEY}")),
        // Quotes in namespaces are escaped. An empty item after a trailing backslash keeps it from
        // escaping the closing quote.
        (
            AllowedSigner { namespaces: namespaces(&["a\"b", "c\\\"d", "e f"]), ..signer(&["a"]) },
            format!("a namespaces=\"a\\\"b,c\\\\\"d,e f\" {KEY}"),
        ),
        (AllowedSigner { namespaces: namespaces(&["x\\"]), ..signer(&["a"]) }, format!("a namespaces=\"x\\,\" {KEY}")),
        // The key's comment is left out, since a line break in it would start a new entry
        (
            AllowedSigner {
                key: PublicKey { comment: Some(format!("comment\nmallory@confurious.io {KEY}")), ..PublicKey::from_string(KEY).unwrap() },
                ..signer(&["mitchell@confurious.io"])
            },
            format!("mitchell@confurious.io {KEY}"),
        ),
        // RSA keys are written with the key type, not the signature algorithm
        (AllowedSigner { key: rsa.clone(), ..signer(&["a"]) }, format!("a ssh-rsa {}", base64::encode(rsa.encode()))),
    ] {
        assert_eq!(allowed_signer.to_line().unwrap(), expected);
        assert_eq!(AllowedSigner::from_string(&expected).unwrap(), allowed_signer, "{}", expected);
    }
}

// to_line() fails rather than write a field that OpenSSH would read back differently
#[test]
fn write_allowed_signer_rejects_unwritable_fields() {
    use AllowedSignerParsingError::*;

    let assert_fails = |allowed_signer: AllowedSigner, expected: AllowedSignerParsingError| {
        let actual = allowed_signer.to_line().unwrap_err();
        assert_eq!(format!("{:?}", actual), format!("{:?}", Error::InvalidAllowedSigner(expected)), "{:?}", allowed_signer);
    };

    // Lists can't hold an empty item, a comma, a line feed or NUL, and a quoted principals field
    // ends at the next quote
    for principals in [&[][..], &[""], &["a,b"], &["a\"b"], &["a\nb"], &["a\0b"]] {
        assert_fails(signer(principals), InvalidPrincipals);
    }
    for list in [&[""], &["a,b"], &["a\nb"], &["a\0b"]] {
        assert_fails(AllowedSigner { namespaces: namespaces(list), ..signer(&["a"]) }, InvalidOption("namespaces".into()));
    }

    // OpenSSH rejects the epoch and anything before it, and needs a four-digit year
    for (valid_after, valid_before, name) in [
        (Some(0), None, "valid-after"),
        (None, Some(0), "valid-before"),
        (Some(i64::MIN), None, "valid-after"),
        (None, Some(i64::MAX), "valid-before"),
        (None, Some(253402300800), "valid-before"),
    ] {
        assert_fails(AllowedSigner { valid_after, valid_before, ..signer(&["a"]) }, InvalidOption(name.into()));
    }

    // valid-before must be later
    for (valid_after, valid_before) in [(1714867200, 1714867200), (1714867201, 1714867200)] {
        assert_fails(AllowedSigner { valid_after: Some(valid_after), valid_before: Some(valid_before), ..signer(&["a"]) }, InvalidTimestamps);
    }

    let cert = PublicKey::from_string(include_str!("certs/ed25519_signed_by_ed25519-cert.pub")).unwrap();
    assert_fails(AllowedSigner { key: cert, ..signer(&["a"]) }, InvalidKey);
}
