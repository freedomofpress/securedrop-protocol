use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use axum::{
    Router,
    routing::{get, post},
};
use rand::Rng;
use securedrop_demo_server::Server;
use securedrop_protocol_minimal::keys::NewsroomKeyPair;
use securedrop_protocol_minimal::{
    Enrollment, Envelope, FpfOnNewsroom, NewsroomOnJournalist, Signature, SignedKeyBundlePublic,
};

use uuid::Uuid;

use super::handlers::*;
use super::{load_fpf_sig, load_keypair};

pub type ServerMessageStore = HashMap<Uuid, Envelope>;

/// An enrolled journalist's long term enrollment together with the newsroom's
/// signature over their verifying key - together so it can be served to sources.
#[derive(Clone)]
pub(crate) struct EnrolledJournalist {
    pub(crate) enrollment: Enrollment,
    pub(crate) nr_sig: Signature<NewsroomOnJournalist>,
}

/// In-memory newsroom state
///
/// Note: demo only, in memory only, nothing yet persisted to disk
pub(crate) type AppState = Arc<Mutex<Server>>;

pub(crate) fn start(port: u16) -> Result<()> {
    let rt = tokio::runtime::Runtime::new().context("starting tokio runtime")?;
    rt.block_on(serve(port))
}

async fn serve(port: u16) -> Result<()> {
    let kp = load_keypair()?;
    let fpf_sig = load_fpf_sig()?;

    let mut rng = rand::rng();
    // For demo purposes, use seed server rng
    let server_rng_seed = rng.next_u64();

    // todo: we might want to allow this?
    if fpf_sig.is_none() {
        eprintln!(
            "warning: no FPF signature stored (run `newsroom set-fpf-sig`); \
             sources will be unable to fetch newsroom keys"
        );
    }

    let state: AppState = Arc::new(Mutex::new(Server::with_newsroom_keys(
        kp,
        fpf_sig,
        server_rng_seed,
    )));

    #[cfg(feature = "testing")]
    {
        println!("*** features: testing feature enabled (journalist auto-enrollment) ***");
    }

    #[cfg(not(feature = "testing"))]
    println!(
        "*** features: testing feature disabled.***\n offline signing required for journalist enrollment."
    );

    let mut app = Router::new()
        .route("/", get(|| async { "securedrop newsroom (demo)\n" }))
        .route("/welcome", get(get_welcome))
        .route("/newsroom/journalists/enroll", post(post_enroll))
        .route("/newsroom/journalists/keys", post(post_replenish))
        .route("/journalists/keys", get(get_journalist_ephemeral_keys))
        .route("/messages", post(post_message))
        .route("/messages/{id}", get(get_message))
        .route("/challenges", get(get_challenges));

    #[cfg(feature = "testing")]
    {
        app = app.route(
            "/newsroom/journalists/sign",
            post(post_sign_journalist_testing_only),
        );
    }

    let app = app.with_state(state);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding to {addr}"))?;
    println!("Newsroom server listening on http://{addr}");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("server error")?;
    Ok(())
}

async fn shutdown_signal() {
    tokio::signal::ctrl_c()
        .await
        .expect("install ctrl-c handler");
    println!("\nShutting down.");
}
