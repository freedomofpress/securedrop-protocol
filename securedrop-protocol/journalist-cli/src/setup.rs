use std::fs;

use anyhow::{Context, Result, bail};
use securedrop_protocol_minimal::api::JournalistApi;
use securedrop_protocol_minimal::wire::core::WelcomeBundle;
use securedrop_protocol_minimal::wire::setup::{
    JournalistEphemeralKeyResponse, JournalistSetupRequest, JournalistSetupResponse,
};
use securedrop_protocol_minimal::{Enrollable, Journalist};

use crate::application::application;
use crate::storage::{
    append_ephemeral_secrets, load_journalist, long_term_path, newsroom_sig_path, newsroom_vk_path,
    write_secret,
};

pub(crate) fn init(force: bool) -> Result<()> {
    let path = long_term_path()?;
    if path.exists() && !force {
        bail!(
            "a journalist key already exists at {}\nuse `init --force` to overwrite it",
            path.display()
        );
    }

    let mut rng = rand::rng();
    let journalist = Journalist::new(&mut rng, 0);
    let vk = (*journalist.signing_key()).into_bytes();
    let bytes = journalist.long_term_bytes().as_bytes();

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    write_secret(&path, &bytes)?;

    println!("Saved to:                 {}", path.display());
    println!("Journalist verifying key: {}\n", hex::encode(vk));
    println!("Hand this verifying key to the newsroom for signing.");
    Ok(())
}

pub(crate) fn enroll(server: &str, force: bool) -> Result<()> {
    let sig_path = newsroom_sig_path()?;
    let vk_path = newsroom_vk_path()?;
    if (sig_path.exists() || vk_path.exists()) && !force {
        bail!(
            "newsroom enrollment already exists at {} and {}\nuse `enroll --force` to overwrite it",
            sig_path.display(),
            vk_path.display()
        );
    }

    let journalist = load_journalist()?;

    let app = application(server);
    let welcome = app.request_keys()?;

    let vk_nr = welcome.newsroom_verifying_key;
    let vk_nr_bytes = vk_nr.into_bytes();

    let request = JournalistSetupRequest {
        enrollment: journalist.make_enrollment_bundle(),
    };

    #[cfg(feature = "testing")]
    {
        let signed = app.request_newsroom_signing_test_only(&journalist)?;
        let signature_bytes = signed.sig.as_bytes();

        let vk_j_bytes = (*journalist.signing_key()).into_bytes();
        vk_nr
            .verify(&vk_j_bytes, &signed.sig)
            .context("newsroom signature does not verify against the fetched vk_NR")?;

        app.enroll(signed)?;

        if let Some(parent) = sig_path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }

        write_secret(&vk_path, &vk_nr_bytes)?;
        write_secret(&sig_path, &signature_bytes)?;

        println!("Enrolled with newsroom at {server}.\n");
        println!("Newsroom verifying key: {}", hex::encode(vk_nr_bytes));
        println!("Newsroom signature:     {}", hex::encode(signature_bytes));

        Ok(())
    }
    #[cfg(not(feature = "testing"))]
    {
        bail!("Must sign offline or run with --features testing for online signing.")
    }
}

pub(crate) fn replenish(server: &str, count: usize) -> Result<()> {
    // Journalist has to be enrolled first else we need to bail
    if !newsroom_vk_path()?.exists() {
        bail!("not enrolled yet\nrun `enroll --server <url>` first");
    }

    let mut journalist = load_journalist()?;
    let mut rng = rand::rng();

    let mut app = application(server);

    journalist.generate_ephemeral_bundles(&mut rng, count);

    let response = app.upload_short_lived_keys(&journalist)?;

    // We save the secrets so we can use them later
    append_ephemeral_secrets(&journalist.ephemeral_bundle_bytes())?;

    println!("Uploaded {count} ephemeral key bundles to {server}.\n");
    println!(
        "Server now stores {} ephemeral key bundles for this journalist.",
        response.stored
    );
    Ok(())
}
