//! Client API traits for the SecureDrop protocol.
//!
//! This module defines the shared API surface for both source and journalist
//! clients. The [`Api`] trait provides common operations such as key fetching,
//! signature verification, and message submission. The [`JournalistApi`] trait
//! extends [`Api`] with journalist-specific operations like enrollment and
//! ephemeral key management.
//!
//! # Trust model
//!
//! Key verification follows a chain of trust:
//! 1. The FPF signing key is a trust anchor (pre-distributed out of band).
//! 2. The newsroom's verifying key is signed by FPF.
//! 3. Each journalist's signing key is signed by the newsroom.
//! 4. Each journalist's long-term and short-term key bundles are self-signed.

mod client;
mod common;
mod server;

pub use common::HasRng;

// for clients
pub use client::{
    Api, ApplicationCallback, ApplicationCore, ClientApplicationData, ClientProtocol,
    DefaultProtocol, JournalistApi, NetworkError, ProtocolError, Untrusted,
};

// For server implementors
pub use server::{ServerApiError, ServerContract};
