use clap::{Arg, Command};
use sshcerts::error::Error;
use sshcerts::fido::generate::{generate_new_ssh_key_with_algorithm, KeyAlgorithm};
use std::fs::File;

fn main() -> Result<(), Error> {
    env_logger::init();
    let matches = Command::new("new-fido-sshkey")
        .version(env!("CARGO_PKG_VERSION"))
        .author("Mitchell Grenier <mitchell@confurious.io>")
        .about("Generate a new SSH Key backed by a hardware token")
        .arg(
            Arg::new("algorithm")
                .help("Credential algorithm to request from the token")
                .long("algorithm")
                .short('a')
                .possible_values(["ed25519", "p256", "p384"])
                .default_value("ed25519"),
        )
        .arg(
            Arg::new("pin")
                .help("If using an SK key handle, what PIN to use with the key (not always needed)")
                .long("pin")
                .short('p')
                .required(false)
                .takes_value(true),
        )
        .arg(
            Arg::new("device")
                .help("Device path (ignored by the Mozilla backend)")
                .long("device")
                .short('d')
                .required(false)
                .takes_value(true),
        )
        .arg(
            Arg::new("out")
                .help("Path to write the resultant private key handle to")
                .long("out")
                .short('o')
                .required(false)
                .takes_value(true),
        )
        .get_matches();

    let pin = matches.value_of("pin").map(str::to_owned);
    let device_path = matches.value_of("device").map(str::to_owned);
    let algorithm = match matches.value_of("algorithm") {
        Some("ed25519") => KeyAlgorithm::Ed25519,
        Some("p256") => KeyAlgorithm::EcdsaP256,
        Some("p384") => KeyAlgorithm::EcdsaP384,
        _ => unreachable!("clap checks the algorithm"),
    };

    let key = generate_new_ssh_key_with_algorithm(
        "ssh:test_sk_key",
        "new-fido-sshkey",
        pin,
        device_path,
        algorithm,
    )?;
    println!("{}", key.private_key.pubkey);

    if let Some(path) = matches.value_of("out") {
        key.private_key.write(&mut File::create(path)?)?;
    } else {
        println!("Your new private key handle:");
        key.private_key.write(&mut std::io::stdout())?;
    }
    Ok(())
}
