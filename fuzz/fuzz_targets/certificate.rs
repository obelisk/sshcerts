#![no_main]

use std::{collections::HashMap, sync::LazyLock};

use libfuzzer_sys::fuzz_target;
use sshcerts::{CertType, Certificate};

#[path = "../../tests/certs/mod.rs"]
mod certs;

static KEYS: LazyLock<certs::TestKeys> = LazyLock::new(certs::TestKeys::load);

type Options = HashMap<String, String>;

fuzz_target!(|input: (u8, bool, String, Vec<String>, Options, Options)| {
    let (key, host, id, principals, options, extensions) = input;
    let kind = if host { CertType::Host } else { CertType::User };
    let subject = &KEYS.subjects[key as usize % KEYS.subjects.len()];
    let mut cert = Certificate::builder(subject, kind, &KEYS.ca.pubkey)
        .unwrap()
        .serial(1)
        .key_id(id)
        .valid_before(u64::MAX)
        .set_principals(&principals)
        .set_critical_options(options)
        .set_extensions(extensions);
    // Zero the nonce so runs are reproducible, and clear the reserved field
    // since it's always written out empty.
    cert.nonce.fill(0);
    cert.reserved.clear();
    let cert = cert.sign(&KEYS.ca).unwrap();

    assert_eq!(Certificate::from_bytes(&cert.serialized).unwrap(), cert);
    let mut text = Certificate::from_string(&cert.to_string()).unwrap();
    // Only the text format has a comment, so drop it before comparing.
    text.comment = None;
    assert_eq!(text, cert);
});
