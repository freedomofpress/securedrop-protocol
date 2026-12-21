use anyhow::{Context, Result, bail};
use securedrop_protocol_minimal::Source;
use securedrop_protocol_minimal::api::{Api, ApplicationCore, DefaultProtocol};
use securedrop_protocol_minimal::wire::core::{JournalistEphemeralKeys, WelcomeBundle};
use serde::Deserialize;

use crate::util::{application, parse_fpf_vk, read_passphrase};

#[derive(Deserialize)]
struct MessageSubmitResponse {
    message_id: String,
}

pub(crate) fn submit(server: &str, fpf_vk_hex: &str, message: &str) -> Result<()> {
    let fpf_vk = parse_fpf_vk(fpf_vk_hex)?;

    let passphrase = read_passphrase()?;
    let mut source = Source::from_passphrase(passphrase.trim())
        .context("not a valid BIP39 recovery passphrase")?;

    let mut rng = rand::rng();

    let mut app = application(server);

    let welcome = app.request_keys()?;

    app.handle_welcome(&welcome, &fpf_vk)?;

    let short_lived = app.request_message_keys()?;

    // Assemble the public view, encrypt, and submit one envelope each.
    let mut message_ids = 0;
    let journalists = app
        .verify_ephemeral(&welcome.journalists, &short_lived)
        .context("journalists one-time key failed verification")?;

    for journalist in journalists {
        app.send_message(message.as_bytes(), &source, &journalist)
            .context("submitting message")?;
        message_ids += 1;
    }

    // The server doesn't return message ids
    println!(
        "Submitted to {} journalist(s) at {server} ({} enrolled)",
        message_ids,
        welcome.journalists.len()
    );

    Ok(())
}
