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
    // Keep the signed input reproducible and match the empty reserved field on the wire.
    cert.nonce.fill(0);
    cert.reserved.clear();
    let cert = cert.sign(&KEYS.ca).unwrap();

    assert_eq!(Certificate::from_bytes(&cert.serialized).unwrap(), cert);
    let mut text = Certificate::from_string(&cert.to_string()).unwrap();
    // The optional comment only exists in the text representation.
    text.comment = None;
    assert_eq!(text, cert);
});
