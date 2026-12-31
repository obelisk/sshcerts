use sshcerts::error::Error;
use sshcerts::ssh::{
    AllowedSigner, AllowedSignerParsingError as ParseError, AllowedSigners, KeyType,
};
use sshcerts::PublicKey;

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDO0VQD9TIdICZLWFWwtf7s8/aENve8twGTEmNV0myh5";

fn signer(principals: &[&str]) -> AllowedSigner {
    AllowedSigner {
        principals: principals.iter().map(|p| p.to_string()).collect(),
        cert_authority: false,
        touch_required: false,
        verify_required: false,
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
    assert_eq!(
        parsed.to_line().unwrap(),
        format!(
            r#"alice,bob cert-authority,namespaces="git,file",valid-after="20240101000000Z",valid-before="20240505123045Z" {KEY}"#
        )
    );
}

#[test]
fn parse_quoted_fields_and_comments() {
    for (line, expected) in [
        (format!("alice {KEY}"), signer(&["alice"])),
        (format!("alice,,bob, {KEY}"), signer(&["alice", "", "bob"])),
        (format!("alice,, {KEY}"), signer(&["alice", ""])),
        (
            format!(r#""alice smith,bob" {KEY} # "comment"#),
            signer(&["alice smith", "bob"]),
        ),
        // OpenSSH's strdelimw() lets a quoted section start inside the field.
        (format!(r#"a"b c" {KEY}"#), signer(&["ab c"])),
        // The closing quote ends the field even without a separator.
        (format!(r#"zo"ë smith"{KEY}"#), signer(&["zoë smith"])),
        // A quote in the key comment doesn't belong to the principals field.
        (format!(r#"alice {KEY} "unfinished"#), signer(&["alice"])),
        (
            format!(
                "alice \t ,,CERT-AUTHORITY,,Namespaces=\"git,,#a b,c\\\"d\"\t{}",
                KEY.replace(' ', "\t")
            ),
            AllowedSigner {
                cert_authority: true,
                namespaces: Some(vec!["git".into(), "".into(), "#a b".into(), "c\"d".into()]),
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
        let parsed = AllowedSigner::from_string(&line).unwrap();
        assert_eq!(parsed, expected, "{line}");
        let written = parsed.to_line().unwrap();
        assert_eq!(
            AllowedSigner::from_string(&written).unwrap(),
            parsed,
            "{written}"
        );
    }
}

#[test]
fn only_the_backslash_before_a_quote_is_consumed() {
    let line = format!(r#"alice namespaces="a\\" b,c\d",cert-authority {KEY}"#);
    let parsed = AllowedSigner::from_string(&line).unwrap();
    assert_eq!(parsed.namespaces.unwrap(), [r#"a\" b"#, r"c\d"]);
    assert!(parsed.cert_authority);

    let unclosed = format!(r#"alice namespaces="tail\\" {KEY}"#);
    assert!(matches!(
        AllowedSigner::from_string(&unclosed),
        Err(Error::InvalidAllowedSigner(ParseError::InvalidQuotes))
    ));
}

#[test]
fn reject_invalid_entries() {
    let data = KEY.strip_prefix("ssh-ed25519 ").unwrap();
    let cert = include_str!("certs/ed25519_signed_by_ed25519-cert.pub");
    for line in [
        String::new(),
        format!("# alice {KEY}"),
        format!("\"a b {KEY}"),
        format!(r#""" {KEY}"#),
        format!("alice {KEY}\nbob {KEY}"),
        format!("a\0b {KEY}"),
        "alice cert-authority".into(),
        format!("alice ecdsa-sha2-nistp384 {data}"),
        format!("alice {KEY}AAAA"), // Extra bytes inside the key blob
        format!("alice \"ssh-ed25519\" {data}"),
        format!("alice ssh-ed25519 \"{data}\""),
        format!("alice ssh-ed25519\u{a0}{data} comment"),
        format!("alice {cert}"),
    ] {
        assert!(AllowedSigner::from_string(&line).is_err(), "{line:?}");
    }

    assert!(matches!(
        AllowedSigners::from_string("# comment\n\nalice cert-authority"),
        Err(Error::InvalidAllowedSigners(ParseError::MissingKey, 3))
    ));
}

#[test]
fn reject_invalid_options() {
    let parse = |options: &str| AllowedSigner::from_string(&format!("alice {options} {KEY}"));
    for options in [
        r#"cert-authority namespaces="git""#,
        r#"cert-authority="x""#,
        r#"touch-required="yes""#,
        r#"no-touch-required="yes""#,
        r#"verify-required="yes""#,
        r#"no-verify-required="yes""#,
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
                Err(Error::InvalidAllowedSigner(ParseError::DuplicateOptions(_)))
            ),
            "{options}"
        );
    }
    assert!(matches!(
        parse(r#"valid-before="20240505",valid-after="20240505""#),
        Err(Error::InvalidAllowedSigner(ParseError::InvalidTimestamps))
    ));
}

#[test]
fn parse_security_key_options() {
    let touch = "touch-required";
    let verify = "verify-required";
    let both = "touch-required,verify-required";
    let neither = "no-touch-required,no-verify-required";

    // The last setting for each flag wins independently.
    for (options, touch_required, verify_required, output) in [
        (format!("{neither},{both}"), true, true, both),
        (format!("{both},No-Touch-Required"), false, true, verify),
        (format!("{both},no-verify-required"), true, false, touch),
    ] {
        let parsed = AllowedSigner::from_string(&format!("alice {options} {KEY}")).unwrap();
        let expected = AllowedSigner {
            touch_required,
            verify_required,
            ..signer(&["alice"])
        };
        assert_eq!(parsed, expected, "{options}");
        let written = parsed.to_line().unwrap();
        assert_eq!(written, format!("alice {output} {KEY}"));
        assert_eq!(AllowedSigner::from_string(&written).unwrap(), expected);
    }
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
        ("20161231235960Z", 1483228800), // OpenSSH carries a leap second into the next minute.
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

#[test]
fn write_quoted_patterns() {
    let mut entry = signer(&["#alice"]);
    entry.namespaces = Some(vec![r#"a\" b"#.into(), "tail\\".into()]);
    let line = entry.to_line().unwrap();
    assert_eq!(
        line,
        format!(r##""#alice" namespaces="a\\" b,tail\," {KEY}"##)
    );
    assert_eq!(AllowedSigner::from_string(&line).unwrap(), entry);
}

#[test]
fn write_plain_key_without_comment() {
    let mut entry = signer(&["alice"]);
    entry.key = PublicKey::from_string(include_str!("keys/public/rsa-sha2-512-4096.pub")).unwrap();
    entry.key.comment = Some(format!("comment\nmallory {KEY}"));

    let line = entry.to_line().unwrap();
    assert_eq!(
        line,
        format!("alice ssh-rsa {}", base64::encode(entry.key.encode()))
    );
    assert_eq!(AllowedSigner::from_string(&line).unwrap(), entry);
}

#[test]
fn reject_unwritable_entries() {
    for principals in [&[][..], &[""], &["a,b"], &["a\"b"], &["a\nb"], &["a\0b"]] {
        assert!(signer(principals).to_line().is_err(), "{principals:?}");
    }
    for namespace in ["a,b", "a\nb", "a\0b"] {
        let mut entry = signer(&["alice"]);
        entry.namespaces = Some(vec![namespace.into()]);
        assert!(entry.to_line().is_err(), "{namespace:?}");
    }

    // A security key needs an application before it can be encoded.
    let mut entry = signer(&["alice"]);
    entry.key.key_type = KeyType::from_name("sk-ssh-ed25519@openssh.com").unwrap();
    assert!(matches!(
        entry.to_line(),
        Err(Error::InvalidAllowedSigner(ParseError::InvalidKey))
    ));

    let mut entry = signer(&["alice"]);
    for time in [0, 253_402_300_800] {
        entry.valid_before = Some(time);
        assert!(entry.to_line().is_err(), "{time}");
    }
    entry.valid_before = Some(1);
    entry.valid_after = Some(1);
    assert!(matches!(
        entry.to_line(),
        Err(Error::InvalidAllowedSigner(ParseError::InvalidTimestamps))
    ));
}

#[test]
fn ssh_keygen_verifies_written_entry() {
    use std::fs::{self, File};
    use std::io::{ErrorKind, Write};
    use std::process::Command;

    let mut entry = signer(&["#alice smith"]);
    entry.namespaces = Some(vec!["file".into(), "a\"b".into(), "tail\\".into()]);
    entry.valid_before = Some(1714867200); // 2024-05-05 UTC
    let line = entry.to_line().unwrap();
    assert_eq!(AllowedSigner::from_string(&line).unwrap(), entry);

    let path = std::env::temp_dir().join(format!("sshcerts-signers-{}", std::process::id()));
    // OpenSSH accepts the exact valid-before instant.
    for (date, allowed) in [("20240505000000Z", true), ("20240505000001Z", false)] {
        writeln!(File::create_new(&path).unwrap(), "{line}").unwrap();
        let result = Command::new("ssh-keygen")
            .args(["-Y", "verify", "-I", "#alice smith", "-n", "file"])
            .args(["-s", "tests/signatures/ed25519_1_Test.sig", "-f"])
            .arg(&path)
            .args(["-O", &format!("verify-time={date}")])
            .stdin(File::open("tests/messages/Test").unwrap())
            .output();
        fs::remove_file(&path).unwrap();
        let output = match result {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                eprintln!("Skipping verification because ssh-keygen is unavailable");
                return;
            }
            result => result.unwrap(),
        };
        assert_eq!(
            output.status.success(),
            allowed,
            "{date}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
