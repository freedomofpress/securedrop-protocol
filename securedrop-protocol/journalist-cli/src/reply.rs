use anyhow::{Context, Result};
use rand_core::{CryptoRng, RngCore};
use securedrop_protocol_minimal::api::Api;
use securedrop_protocol_minimal::wire::core::{
    JournalistEphemeralKeys, JournalistLongTermView, WelcomeBundle,
};
use securedrop_protocol_minimal::{
    Enrollable, Journalist, JournalistPublicView, SourcePublicView, UserPublic,
};
use serde::Deserialize;

use crate::application::application;
use crate::storage::{load_inbox, load_journalist, load_newsroom_vk};

#[derive(Deserialize)]
struct MessageSubmitResponse {
    message_id: String,
}

pub(crate) fn reply(server: &str, message_id: &str, message: &str) -> Result<()> {
    let journalist = load_journalist()?;
    let own_vk = journalist.signing_key().into_bytes();

    let inbox = load_inbox()?;
    let entry = inbox
        .iter()
        .find(|e| e.message_id == message_id)
        .with_context(|| format!("message {message_id} not found in inbox: run `fetch`"))?;

    let source = SourcePublicView::from_reply_keys(
        entry.sender_fetch_pk,
        entry.sender_apke_pk.clone(),
        entry.sender_metadata_pk.clone(),
    );

    let newsroom_vk = load_newsroom_vk()?;

    let mut app = application("http://127.0.0.1:8000");
    let welcome: WelcomeBundle = app.request_keys()?;
    let journalists = welcome.journalists;
    let all = app.verify_long_term(journalists, &welcome.newsroom_verifying_key)?;

    let short_lived = app.request_message_keys()?;

    // send to all but self
    let signing_key_bytes = journalist.signing_key().into_bytes();

    let all_others: Vec<_> = all
        .iter()
        .filter(|i| i.vk.into_bytes() != signing_key_bytes)
        .cloned()
        .collect();

    let recipients_short_lived = app.verify_ephemeral(&all_others, &short_lived)?;

    // Send the reply to the source and to every other journalist so they have the convo history
    let mut rng = rand::rng();
    let mut message_ids = 0; // no longer returned on submit, and they shouldn't be
    let untrusted_message_bytes = message.as_bytes();
    app.send_message(untrusted_message_bytes, &journalist, &source);
    message_ids += 1;
    for view in recipients_short_lived {
        app.send_message(untrusted_message_bytes, &journalist, &view)?;
        message_ids += 1;
    }

    println!(
        "Reply submitted to {} recipient(s) (source + {} other journalist(s)) at {server}.\n",
        message_ids,
        message_ids - 1
    );
    Ok(())
}
