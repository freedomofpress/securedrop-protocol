use std::collections::HashSet;

use anyhow::{Context, Result};
use securedrop_protocol_minimal::DHPublicKey;
use securedrop_protocol_minimal::Envelope;
use securedrop_protocol_minimal::api::Api;
use securedrop_protocol_minimal::client::message::decrypt_with_sender;
use securedrop_protocol_minimal::wire::core::MessageChallengeFetchResponse;

use crate::application::application;
use crate::storage::{InboxEntry, load_ephemeral_secrets, load_inbox, load_journalist, save_inbox};

pub(crate) fn fetch(server: &str) -> Result<()> {
    // Load the long term keys plus the retained ephemeral secrets
    // The fetch key solves the challenges, and the ephemeral bundles decrypt the messages.
    let mut journalist = load_journalist()?;
    journalist.load_ephemeral_bundles(load_ephemeral_secrets()?);

    let app = application(server);

    // This avoids fetching the same message multiple times in a single fetch (in case of decryption failures). The failed IDs may be better to store in the Inbox.
    let mut fetched: HashSet<String> = HashSet::new();
    let mut inbox = load_inbox()?;
    let mut new_count = 0;

    // in the spec in step 7, we request a fresh challenge set, solve it,
    // download at most one new message, then repeat from `RequestMessages` while
    // anything remains
    loop {
        let challenges: MessageChallengeFetchResponse = app.fetch_challenges()?;

        let cids = app.solve_challenges(&journalist, challenges)?;

        let Some(id) = cids.into_iter().find(|cid| {
            !inbox.iter().any(|e| e.message_id == cid.to_string())
                && !fetched.contains(&cid.to_string())
        }) else {
            break;
        };
        let id_str = id.to_string();

        let envelope: Envelope = app
            .fetch_message(id)?
            .context("No matching message id found")?;

        fetched.insert(id.to_string());

        // TODO(#408): once decrypted, the ephemeral key bundle this message
        // was encrypted to should be deleted. currently protocol-minimal
        // doesn't yet expose which bundle decrypted the message or a way to
        // remove it, so consumed keys are currently retained.
        let Ok((plaintext, sender_apke)) = decrypt_with_sender(&journalist, &envelope) else {
            // Decryption failed, discard
            continue;
        };
        let text = String::from_utf8_lossy(&plaintext.msg).into_owned();

        inbox.push(InboxEntry {
            message_id: id_str,
            text,
            sender_fetch_pk: plaintext.sender_fetch_key,
            sender_apke_pk: sender_apke,
            sender_metadata_pk: plaintext.sender_reply_pubkey_hybrid,
        });
        new_count += 1;
    }
    save_inbox(&inbox)?;

    if inbox.is_empty() {
        println!("No messages.");
        return Ok(());
    }

    println!("{} new message(s); {} in inbox.\n", new_count, inbox.len());
    for entry in &inbox {
        println!("[{}]", entry.message_id);
        println!("{}\n", entry.text);
    }
    Ok(())
}
