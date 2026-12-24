# Fuzzing

With Rust nightly and `cargo-fuzz` installed, run a short check from the
repository root.

```sh
cargo +nightly fuzz run allowed_signer -- -max_total_time=60 -seed_inputs=tests/allowed_signers/good_allowed_signers
cargo +nightly fuzz run certificate -- -max_total_time=60
```

The `allowed_signer` target passes generated strings to the single-entry and
file parsers, starting from `tests/allowed_signers/good_allowed_signers`.
Parse errors are expected. A panic fails the run.

The `certificate` target builds user and host certificates with generated
key IDs, principals, critical options and extensions. It signs them with the
Ed25519 test key and checks that both the binary and OpenSSH text forms
parse back to the signed certificate. Only the text form carries a comment.
The RSA, ECDSA, Ed25519 and security key subjects use local fixtures and
require no hardware.

To add a target, run `cargo +nightly fuzz add <name>` and edit
`fuzz/fuzz_targets/<name>.rs`.

GitHub Actions runs [fuzz tests](../.github/workflows/fuzz.yml) nightly.
