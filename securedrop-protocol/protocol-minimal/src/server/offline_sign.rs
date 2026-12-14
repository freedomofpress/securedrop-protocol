//! Stateless server-side cryptographic operations for the setup steps of the protocol.
// This module contains mock implementations that would run on hardware.

use crate::keys::NewsroomKeyPair;
#[cfg(feature = "testing")]
use crate::wire::setup::SignedJournalistEnrollmentBundle;
use crate::{
    FpfOnNewsroom, NewsroomOnJournalist, Signature, VerifyingKey,
    keys::fpf::FPFKeyPair,
    wire::setup::{
        JournalistEphemeralKeyRequest, JournalistSetupRequest, JournalistSetupResponse,
        NewsroomSetupRequest, NewsroomSetupResponse,
    },
};

impl NewsroomSetupRequest {
    /// Setup a newsroom. This corresponds to step 2 in the spec.
    ///
    /// This runs on FPF hardware.
    ///
    /// The generated newsroom verifying key is sent to FPF,
    /// which produces a signature over the newsroom verifying key using the
    /// FPF signing key.
    ///
    /// # Security
    ///
    /// There is a manual verification step here: the caller should
    /// instruct the user to stop, verify the fingerprint out of band, and
    /// then proceed. The caller should also persist the fingerprint and signature
    /// in its local data store.
    ///
    pub fn sign(self, fpf_keys: &FPFKeyPair) -> Result<NewsroomSetupResponse, anyhow::Error> {
        let newsroom_pk_bytes = self.newsroom_verifying_key.into_bytes();
        let sig: Signature<FpfOnNewsroom> = fpf_keys.sign(&newsroom_pk_bytes);
        Ok(NewsroomSetupResponse { sig })
    }
}

impl JournalistSetupRequest {
    /// Setup a journalist. This corresponds to step 3.1 in the spec.
    ///
    /// The newsroom verifies the journalist's self-signature over their
    /// long-term public keys, then signs the journalist's verifying key.
    ///
    /// # Security
    ///
    /// Important! Signing step here simulates a real offline step. Not for prod.
    /// There is a manual verification step here, so the caller should
    /// instruct the user to stop, verify the fingerprint out of band, and
    /// then proceed. The caller should also persist the enrollment and
    /// signature in its local data store.
    ///
    ///
    /// # Errors
    ///
    /// Returns an error if the journalist's self-signature does not verify.
    #[cfg(feature = "testing")]
    pub fn sign(
        &self,
        newsroom_keys: &NewsroomKeyPair,
    ) -> Result<SignedJournalistEnrollmentBundle, anyhow::Error> {
        // Get enrollment key from the request (journalist verification key)

        let vk_j = self.enrollment.verification_key;

        // Verify journalist self-signature over their own pubkeys.
        vk_j.verify(
            &self.enrollment.bundle.bundle_bytes(),
            &self.enrollment.bundle.selfsig,
        )?;

        // Sign the journalist's verifying key.
        let sig: Signature<NewsroomOnJournalist> = newsroom_keys.sign(&vk_j.into_bytes());
        Ok(SignedJournalistEnrollmentBundle {
            enrollment: self.enrollment.clone(),
            sig: sig,
        })
    }
}

impl JournalistEphemeralKeyRequest {
    /// Handle a journalist's ephemeral key replenishment request. This
    /// corresponds to step 3.2 in the spec.
    ///
    /// `vk_j` is the verifying key of an enrolled journalist, which the
    /// caller must take from its own record of enrollments (step 3.1), not
    /// from this request. The request must be made under that key, and each
    /// ephemeral key bundle must be signed by it. The caller is responsible
    /// for storing the bundles.
    ///
    /// # Errors
    ///
    /// Returns an error if the request was not made under `vk_j`, or if any
    /// bundle signature fails verification.
    pub fn verify(&self, vk_j: &VerifyingKey) -> Result<(), anyhow::Error> {
        if self.verifying_key.into_bytes() != vk_j.into_bytes() {
            return Err(anyhow::anyhow!(
                "ephemeral key request is not from the enrolled journalist"
            ));
        }

        // TODO: more efficient way than verifying each signature!
        for i in 0..self.bundles.len() {
            let signed_bundle = &self.bundles[i];
            vk_j.verify(&signed_bundle.0.as_bytes(), &signed_bundle.1)?;
        }
        Ok(())
    }
}
