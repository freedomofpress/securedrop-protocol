use std::collections::HashSet;

use anyhow::{Context, Result, bail};
use securedrop_protocol_minimal::api::Api;
use securedrop_protocol_minimal::client::message::decrypt_with_sender;
use securedrop_protocol_minimal::wire::core::{MessageChallengeFetchResponse, WelcomeBundle};
use securedrop_protocol_minimal::{Envelope, Source, UserPublic};

use crate::util::{application, parse_fpf_vk, read_passphrase};

pub(crate) fn fetch(server: &str, fpf_vk_hex: &str) -> Result<()> {
    let fpf_vk = parse_fpf_vk(fpf_vk_hex)?;

    let passphrase = read_passphrase()?;
    let mut source = Source::from_passphrase(passphrase.trim())
        .context("not a valid BIP39 recovery passphrase")?;

    let mut app = application(server);

    let welcome = app.request_keys()?;
    app.handle_welcome(&welcome, &fpf_vk);

    let mut trusted_senders: HashSet<Vec<u8>> = HashSet::new();
    for journalist in &welcome.journalists {
        // A journalist replies using their long-term APKE key.
        trusted_senders.insert(journalist.signed_longterm_key_bundle.apke().as_bytes());
    }

    let mut fetched: HashSet<String> = HashSet::new();
    let mut shown = 0;
    let mut discarded = 0;

    // in the spec in step 7, we request a fresh challenge set, solve it,
    // download at most one new message, then repeat from `RequestMessages` while
    // anything remains
    loop {
        let challenges = app.fetch_challenges()?;

        let cids = app
            .solve_challenges(&source, challenges)
            .context("solving fetch challenges")?;

        let Some(id) = cids
            .into_iter()
            .find(|cid| !fetched.contains(&cid.to_string()))
        else {
            break;
        };

        let maybe_envelope = app.fetch_message(id)?;
        if maybe_envelope.is_none() {
            bail!("Expected to fetch an envelope")
        }
        let envelope = maybe_envelope.unwrap();

        fetched.insert(id.to_string());
        let Ok((plaintext, sender_apke)) = decrypt_with_sender(&source, &envelope) else {
            // Decryption failed, discard
            discarded += 1;
            continue;
        };
        if !trusted_senders.contains(&sender_apke.as_bytes()) {
            // Reply from a sender that isn't an enrolled journalist, discard
            discarded += 1;
            continue;
        }

        println!("[{id}]");
        println!("{}\n", String::from_utf8_lossy(&plaintext.msg));
        shown += 1;
    }

    if shown == 0 {
        println!("No messages.");
    }
    if discarded > 0 {
        println!("Discarded {discarded} message(s) from unrecognized senders.");
    }
    Ok(())
}
