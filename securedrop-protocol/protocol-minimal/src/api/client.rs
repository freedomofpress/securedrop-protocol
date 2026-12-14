//! Component abstraction boundaries for SecureDrop protocol.
//!
//! This module defines the shared API surface for both source and journalist
//! clients, specified by [`ApplicationContract`](ApplicationContract).
//! Requirements are specified as traits and treated as a contract between the
//! various components, so an API change will be a breaking change and should
//! be handled accordingly.
//!
//! A client application provides:
//!  * A secure high-entropy randomness source, [`HasRng`](HasRng)
//!  * An implementation of the [`ClientProtocol`](ClientProtocol).
//!    The DefaultProtocol implementation provided below is suggested.
//!  * An implementation of [`Api`](Api), the required network calls.
//!    (Journalist application may supply the [`JournalistApi`](JournalistApi),
//!    which extends [`Api`] with journalist-specific API calls for enrollment and
//!    ephemeral key management).
//!  * A reference to the per-instance [`VerifyingKey`](VerifyingKey) (NewsroomKey)
//!  * Optionally, an implementation of the [`ApplicationCallback`](ApplicationCallback) methods, meant for
//!    interacting with the presentation layer/GUI.
//!
//! # Trust model
//!
//! Key verification follows a chain of trust:
//! 1. The FPF signing key is a trust anchor (pre-distributed out of band).
//! 2. The newsroom's verifying key is signed by FPF.
//! 3. Each journalist's signing key is signed by the newsroom.
//! 4. Each journalist's long-term and short-term key bundles are self-signed.

use crate::{
    Enrollable, Enrollment, Envelope, FetchResponse, FpfOnNewsroom, Journalist,
    JournalistPublicView, PaddedPlaintext, Plaintext, Signature, UserPublic, UserSecret,
    VerifyingKey,
    api::common::HasRng,
    client::{
        challenge::solve_fetch_challenges,
        message::{decrypt_with_sender, encrypt},
    },
    message::MessagePublicKey,
    sealed,
    traits::RestrictedApi,
    wire::{
        bundle::SignedKeyBundlePublic,
        core::{
            JournalistEphemeralKeys, JournalistLongTermView, MessageChallengeFetchRequest,
            MessageChallengeFetchResponse, MessageFetchRequest, WelcomeBundle,
        },
        setup::{
            JournalistEphemeralKeyRequest, JournalistEphemeralKeyResponse, JournalistSetupRequest,
            JournalistSetupResponse, SignedJournalistEnrollmentBundle,
        },
    },
};
use alloc::{borrow::ToOwned, vec::Vec};
use anyhow::{Error, Ok, anyhow};
use rand_core::{CryptoRng, Rng};
use uuid::Uuid;

/// The following defines an application that runs SecureDrop Protocol.
///
pub struct ApplicationCore<A: Api, P: ClientProtocol, C: ApplicationCallback, R: HasRng> {
    /// A client application fulfills the API contract.
    /// All networking calls the application makes are part of this contract.
    /// Downstream applications implement this with their own networking stack.
    api: A,

    /// A client application interacts with the underlying protocol.
    /// The DefaultProtocol implementation should be used.
    protocol: P,

    // If a Storage abstraction is useful, its core operations can be defined as a trait.
    // type Storage: Storage;

    // A callback responds to events, either user input or results from predefined operations,
    // and provides a way to update the GUI.
    // Downstream applications implemment these.
    // GUI/presentation-layer events should be handled through callbacks, not by modifying
    // API or Protocol method impls or creating side-effects that occur during other methods.
    // If a new GUI event is required, prefer explicit events with parameterizable methods
    // over stateful/self-referential events with side-effects.
    gui_callback: C,

    /// An application must have a suitable randomness source
    r: R,

    nr_vk: Option<VerifyingKey>,

    signature: Option<Signature<FpfOnNewsroom>>,
}

impl<A: Api, P: ClientProtocol, C: ApplicationCallback, R: HasRng> ApplicationCore<A, P, C, R> {
    pub fn new(api: A, protocol: P, callback: C, r: R) -> ApplicationCore<A, P, C, R> {
        Self {
            api,
            protocol,
            gui_callback: callback,
            r,
            nr_vk: None,
            signature: None,
        }
    }

    // Begin core functionality

    // We may change how the VerifyingKey is provided, but for now this is OK
    /// Returns the stored newsroom verifying key, if one has been verified.
    fn newsroom_verifying_key(&self) -> Option<VerifyingKey> {
        self.nr_vk
    }

    /// Stores a verified newsroom verifying key.
    fn set_newsroom_verifying_key(&mut self, key: VerifyingKey) {
        self.nr_vk = Some(key)
    }

    /// Verifies a newsroom [`WelcomeBundle`] and stores the newsroom key (step 5).
    ///
    /// We check the FPF signature using the newsroom verifying key, then for every
    /// journalist in the roster we verify:
    /// * the newsroom's signature over the journalist's verifying key
    /// * the journalist's signature over their long term keys
    ///
    /// On success the newsroom key is stored, and the long term views can be
    /// cached and reused.
    ///
    /// # Errors
    ///
    /// Returns an error if the FPF signature or any journalist signature is invalid.
    pub fn handle_welcome(
        &mut self,
        welcome: &WelcomeBundle,
        fpf_verifying_key: &VerifyingKey,
    ) -> Result<(), Error> {
        let newsroom_vk = welcome.newsroom_verifying_key;
        fpf_verifying_key
            .verify(&newsroom_vk.into_bytes(), &welcome.fpf_sig)
            .map_err(|_| anyhow::anyhow!("invalid FPF signature on newsroom verifying key"))?;

        self.set_newsroom_verifying_key(newsroom_vk);

        for journalist in welcome.journalists.iter() {
            P::verify_long_term(journalist, &newsroom_vk)?;
        }

        // Example callback passing results to the presentation layer.
        // Here it's just the number of journalists, but it would be something like the
        // clonable representation of their LongTermView
        C::on_result(ClientApplicationData {
            data: Some(welcome.journalists.len()),
        });
        Ok(())
    }

    pub fn verify_ephemeral(
        &self,
        roster: &[JournalistLongTermView],
        ephemeral: &[JournalistEphemeralKeys],
    ) -> Result<Vec<JournalistPublicView>, Error> {
        let available_journalist_identities = P::verify_ephemeral_keys(roster, ephemeral)?;

        // Another example callback
        C::on_result(ClientApplicationData {
            data: Some(available_journalist_identities.len()),
        });
        Ok(available_journalist_identities)
    }

    // TODO: this does not check the key against self.newsroom_verifying_key().
    // should maybe have a separate type for CheckedKey/VerifiedKey and only accept that type
    pub fn verify_long_term(
        &self,
        ltv: &[JournalistLongTermView],
        nr_key: &VerifyingKey,
    ) -> Result<Vec<JournalistLongTermView>, Error> {
        let mut verified = Vec::with_capacity(ltv.len());
        for user in ltv {
            P::verify_long_term(user, nr_key)?;
            verified.push(user.clone());
        }
        Ok(verified)
    }

    pub fn request_keys(&self) -> Result<WelcomeBundle, NetworkError> {
        self.api.request_keys()
    }

    pub fn request_message_keys(&self) -> Result<Vec<JournalistEphemeralKeys>, NetworkError> {
        self.api.request_message_keys()
    }

    pub fn fetch_message(&self, message_id: Uuid) -> Result<Option<Envelope>, Error> {
        let untrusted_msg = self.api.fetch_message(MessageFetchRequest { message_id })?;

        // placeholder
        C::on_result(ClientApplicationData { data: Some(()) });
        Ok(untrusted_msg)
    }

    pub fn fetch_challenges(&self) -> Result<MessageChallengeFetchResponse, Error> {
        let res = self.api.fetch_challenges(MessageChallengeFetchRequest {})?;

        // placeholder
        C::on_result(ClientApplicationData { data: Some(()) });
        Ok(res)
    }

    pub fn solve_challenges<S>(
        &self,
        me: &S,
        challs: MessageChallengeFetchResponse,
    ) -> Result<Vec<Uuid>, Error>
    where
        S: UserSecret + Sized,
    {
        P::solve_fetch_challenges(me, &challs.messages)
    }

    pub fn send_message(
        &mut self,
        untrustedinput: Untrusted<&[u8]>,
        sender: &impl UserSecret,
        recipient: &impl UserPublic,
    ) -> Result<(), Error> {
        // Placeholder, actual unwrap/sanitize/normalize should do something
        let input = untrustedinput.0;

        let env = P::encrypt_message(self.r.rng(), input, sender, recipient)?;
        let resp = self.api.submit_message(env)?;

        // placeholder, to fill with http status etc (but: not message id!)
        C::on_result(ClientApplicationData { data: Some(()) });
        Ok(())
    }
}

// Additional journalist functionality available to JournalistAPI implementors
impl<A: JournalistApi, P: ClientProtocol, C: ApplicationCallback, R: HasRng>
    ApplicationCore<A, P, C, R>
{
    pub fn enroll(
        &self,
        signed_request: SignedJournalistEnrollmentBundle,
    ) -> Result<JournalistSetupResponse, Error> {
        self.api.post_enrollment_request(signed_request)
    }

    // Does not do kgen, on purpose
    pub fn upload_short_lived_keys(
        &self,
        journalist: &Journalist,
    ) -> Result<JournalistEphemeralKeyResponse, Error> {
        self.api
            .post_ephemeral_key_request(JournalistEphemeralKeyRequest {
                verifying_key: journalist.signing_key().to_owned(),
                bundles: journalist.signed_keybundles(),
            })
    }

    // Temporary helper to demo offline signing.
    #[cfg(feature = "testing")]
    pub fn request_newsroom_signing_test_only(
        &self,
        journalist: &Journalist,
    ) -> Result<SignedJournalistEnrollmentBundle, Error> {
        self.api.request_signing_test_only(JournalistSetupRequest {
            enrollment: journalist.make_enrollment_bundle(),
        })
    }
}

// Stub, handle untrusted input, eg via `sanitize(in: Untrusted<T>) -> T` function
#[derive(Clone)]
pub struct Untrusted<T>(pub T);

// Data returned to the client application
pub struct ClientApplicationData<T> {
    pub data: Option<T>,
}
pub trait ApplicationCallback {
    // Should contain eg ClientApplicationData
    fn on_result<T>(data: ClientApplicationData<T>);
}

// Protocol should have its own error type but for now we alias
pub type ProtocolError = anyhow::Error;

/// Protocol Definition. This is the boundary between the protocol and the enclosing application.
/// The rest of the application should only be aware of: relevant high-level types and ProtocolErrors,
/// these methods are invoked by the application.
/// Eventually, visibility of all other protocol specific types and components should be restricted to
/// within the protocol module.
pub trait ClientProtocol {
    /// Encrypts and submits a message from `sender` to `recipient`.
    ///
    /// Handles padding, plaintext construction (including sender reply keys),
    /// and hybrid encryption. This covers step 6 (source submissions) and
    /// step 9 (journalist replies) in the protocol spec.
    ///
    /// # Errors
    ///
    /// Returns an error if encryption fails.
    fn encrypt_message<R, P, S>(
        rng: &mut R,
        message: &[u8],
        sender: &S,
        recipient: &P,
    ) -> Result<Envelope, ProtocolError>
    where
        R: Rng + CryptoRng,
        P: UserPublic,
        S: UserSecret + ?Sized,
    {
        let plaintext = sender.build_message(message.to_vec());
        let padded = PaddedPlaintext::pad(plaintext)?;
        encrypt(rng, sender, &padded, recipient).map_err(anyhow::Error::from)
    }

    fn decrypt_message<R>(
        message: Envelope,
        recipient: &R,
    ) -> Result<(Plaintext, MessagePublicKey), ProtocolError>
    where
        R: UserSecret + Sized,
    {
        // Todo: this should return everything that's needed (Metadata, Message, SenderPublic),
        // and combine/replace the separate decrypt_with_sender and decrypt methods
        Ok(decrypt_with_sender(recipient, &message)?)
    }

    fn verify_long_term(
        journalist: &JournalistLongTermView,
        newsroom_verifying_key: &VerifyingKey,
    ) -> Result<(), ProtocolError> {
        newsroom_verifying_key
            .verify(&journalist.vk.into_bytes(), &journalist.nr_signature)
            .map_err(|_| anyhow::anyhow!("invalid newsroom signature on journalist signing key"))?;
        journalist
            .vk
            .verify(
                &journalist.signed_longterm_key_bundle.bundle_bytes(),
                &journalist.signed_longterm_key_bundle.selfsig,
            )
            .map_err(|_| anyhow::anyhow!("invalid journalist self-signature on long-term keys"))?;
        Ok(())
    }

    fn verify_ephemeral_keys(
        roster: &[JournalistLongTermView],
        ephemeral: &[JournalistEphemeralKeys],
    ) -> Result<Vec<JournalistPublicView>, ProtocolError> {
        let mut views = Vec::new();
        let mut seen: Vec<[u8; 32]> = Vec::new();

        for eph in ephemeral {
            let vk = eph.vk.into_bytes();
            let Some(long_term) = roster.iter().find(|j| j.vk.into_bytes() == vk) else {
                continue; // Discard if no match in roster
            };
            if seen.contains(&vk) {
                return Err(anyhow::anyhow!(
                    "detected multiple ephemeral key bundles for the same journalist signing key"
                ));
            }
            seen.push(vk);

            let signed_bundle = &eph.ephemeral;
            long_term
                .vk
                .verify(&signed_bundle.0.as_bytes(), &signed_bundle.1)
                .map_err(|_| {
                    anyhow::anyhow!("invalid journalist self-signature on one-time keys")
                })?;

            views.push(JournalistPublicView::new(
                long_term.vk,
                long_term.signed_longterm_key_bundle.clone(),
                signed_bundle.clone(),
            ));
        }

        Ok(views)
    }

    /// Solves the encrypted message-ID challenges returned by the server.
    ///
    /// Each [`FetchResponse`] contains an encrypted message ID and a
    /// per-request DH share. The client uses its fetch keypair to recover
    /// message IDs that were addressed to it, discarding the rest.
    ///
    /// Returns the set of [`Uuid`]s for messages belonging to this client.
    fn solve_fetch_challenges<S>(
        recipient: &S,
        challenges: &[FetchResponse],
    ) -> Result<Vec<Uuid>, ProtocolError>
    where
        S: UserSecret + Sized,
    {
        Ok(solve_fetch_challenges(recipient, challenges))
    }
}

// Use default implementation
pub struct DefaultProtocol;
impl ClientProtocol for DefaultProtocol {}

// Example for now
pub type NetworkError = anyhow::Error;

/// Network [`Api`](Api) common to all clients.
/// TODO: the response types should be Untrusted<T>.
pub trait Api {
    /// Initial request made to the server to retrive instance-specific roster
    fn request_keys(&self) -> Result<WelcomeBundle, NetworkError>;

    /// TODO: combine with previous
    fn request_message_keys(&self) -> Result<Vec<JournalistEphemeralKeys>, NetworkError>;

    /// Creates a request to fetch encrypted message IDs from the server.
    ///
    /// Corresponds to step 7 in the protocol spec. The server returns a
    /// fixed-size set of challenges (encrypted message IDs) that the client
    /// must solve using [`solve_fetch_challenges`](Api::solve_fetch_challenges).
    fn fetch_challenges(
        &self,
        req: MessageChallengeFetchRequest,
    ) -> Result<MessageChallengeFetchResponse, NetworkError>;

    /// Creates a request to fetch a specific message by its ID.
    ///
    /// Corresponds to steps 8 and 10 in the protocol spec. Returns `None`
    /// if the request cannot be constructed (the default implementation
    /// always returns `Some`).
    fn fetch_message(&self, req: MessageFetchRequest) -> Result<Option<Envelope>, NetworkError>;

    fn submit_message(&self, req: Envelope) -> Result<(), NetworkError>;
}

/// Journalist-specific API operations.
///
/// Extends [`Api`] with enrollment and ephemeral key management.
pub trait JournalistApi: Api {
    fn post_enrollment_request(
        &self,
        request: SignedJournalistEnrollmentBundle,
    ) -> Result<JournalistSetupResponse, Error>;

    fn post_ephemeral_key_request(
        &self,
        kr: JournalistEphemeralKeyRequest,
    ) -> Result<JournalistEphemeralKeyResponse, Error>;

    // Testing-only, simulate offline signing
    #[cfg(feature = "testing")]
    fn request_signing_test_only(
        &self,
        request: JournalistSetupRequest,
    ) -> Result<SignedJournalistEnrollmentBundle, Error>;
}
