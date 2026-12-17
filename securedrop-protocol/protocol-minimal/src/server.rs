//! Server-side cryptographic operations.
//!
//! This module is stateless: sessions and storage are the responsibility of
//! the server implementation (see the `demo-server` crate).

pub mod challenge;
pub mod setup;

/// The maximum number of messages the server stores (`MAX_MESSAGES` in the
/// spec's configuration table).
///
/// This is also the fixed number of challenges returned to every message ID
/// fetch (step 7), so the response size does not reveal how many messages are
/// stored. The server rejects submissions once it holds this many messages
/// (step 6).
pub const MAX_MESSAGES: usize = 500;
