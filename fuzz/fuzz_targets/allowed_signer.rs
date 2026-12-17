#![no_main]

use libfuzzer_sys::fuzz_target;
use sshcerts::ssh::{AllowedSigner, AllowedSigners};

fuzz_target!(|input: &str| {
    let _ = AllowedSigner::from_string(input);
    let _ = AllowedSigners::from_string(input);
});
