//! The setup steps included here are:
//! * Newsroom onboarding (step 2 in the spec),
//! * Journalist initial onboarding (step 3.1 in the spec),
//! * Journalist ephemeral key replenishment (step 3.2 in the spec).
//!
//! The FPF setup process (step 1 in the spec) and source initial setup (step 4 in the spec)
//! are both local only and do not involve any protocol messages.

use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::sign::{FpfOnNewsroom, NewsroomOnJournalist, Signature, VerifyingKey};
use crate::{Enrollment, SignedKeyBundlePublic};

/// Request from the newsroom to FPF for verification.
///
/// Step 2 in the spec.
#[derive(Debug)]
pub struct NewsroomSetupRequest {
    pub newsroom_verifying_key: VerifyingKey,
}

/// Response from FPF to the newsroom.
///
/// Step 2 in the spec.
#[derive(Debug)]
pub struct NewsroomSetupResponse {
    /// A signature over the newsroom verifying key by the FPF signing key
    pub sig: Signature<FpfOnNewsroom>,
}

/// Request from the journalist to the newsroom for initial onboarding.
///
/// Step 3.1 in the spec.
#[derive(Debug)]
#[cfg_attr(not(hax), derive(Serialize, Deserialize))]
pub struct JournalistSetupRequest {
    pub enrollment: Enrollment,
}

/// Response from the newsroom to the journalist for initial onboarding.
///
/// Step 3.1 in the spec.
#[derive(Debug)]
#[cfg_attr(not(hax), derive(Serialize, Deserialize))]
pub struct JournalistSetupResponse {
    /// A signature over the journalist enrollment bundle by the newsroom signing key
    pub sig: Signature<NewsroomOnJournalist>,
}

#[derive(Debug)]
#[cfg_attr(not(hax), derive(Serialize, Deserialize))]
pub struct SignedJournalistEnrollmentBundle {
    pub enrollment: Enrollment,
    pub sig: Signature<NewsroomOnJournalist>,
}

/// Request from the journalist to the SecureDrop server for ephemeral key replenishment.
///
/// Step 3.2 in the spec.
#[derive(Debug)]
#[cfg_attr(not(hax), derive(Serialize, Deserialize))]
pub struct JournalistEphemeralKeyRequest {
    /// The journalist's long-term signing key, used by the server to look up the journalist
    /// and verify each bundle signature.
    pub verifying_key: VerifyingKey,
    /// The signed ephemeral key bundles to be stored by the server.
    pub bundles: Vec<SignedKeyBundlePublic>,
}

/// Response from the SecureDrop server to the journalist for ephemeral key replenishment.
///
/// Step 3.2 in the spec.
#[derive(Debug)]
#[cfg_attr(not(hax), derive(Serialize, Deserialize))]
pub struct JournalistEphemeralKeyResponse {
    /// The number of ephemeral key bundles now stored by the server for this journalist.
    pub stored: usize,
}
