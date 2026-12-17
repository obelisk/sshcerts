# Fuzzing

With Rust nightly and `cargo-fuzz` installed, run a short check from the
repository root.

```sh
cargo +nightly fuzz run allowed_signer -- -runs=1000
```

libFuzzer generates and mutates strings for the single-entry and file
parsers. Parse errors are expected. A panic fails the run.

To add a target, run `cargo +nightly fuzz add <name>` and edit
`fuzz/fuzz_targets/<name>.rs`.

GitHub Actions runs [fuzz tests](../.github/workflows/fuzz.yml) nightly.
