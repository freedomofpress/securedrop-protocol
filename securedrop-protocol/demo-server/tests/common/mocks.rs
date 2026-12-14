//! Server-side protocol implementation
//!
//! This module implements the server-side handling of SecureDrop protocol steps 5-10.

use anyhow::{Error, anyhow};
use rand::rngs::ThreadRng;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore};
use securedrop_demo_server::Server;
use uuid::Uuid;

// used to cheat a bit with connecting the mock app (stateless api, &self)
// to the mock server (stateful, &mut self)
use std::cell::RefCell;

use securedrop_protocol_minimal::Envelope;
use securedrop_protocol_minimal::api::{
    ApplicationCore, ClientApplicationData, ClientProtocol, HasRng, ServerApiError, ServerContract,
};
use securedrop_protocol_minimal::keys::NewsroomKeyPair;
use securedrop_protocol_minimal::schemes::challenge::MAX_MESSAGES;
use securedrop_protocol_minimal::server::challenge::compute_fetch_challenges;
use securedrop_protocol_minimal::sign::{
    FpfOnNewsroom, NewsroomOnJournalist, Signature, VerifyingKey,
};
use securedrop_protocol_minimal::wire::core::{
    JournalistEphemeralKeys, JournalistLongTermView, MessageChallengeFetchRequest,
    MessageChallengeFetchResponse, MessageFetchRequest, WelcomeBundle,
};
use securedrop_protocol_minimal::wire::setup::{
    JournalistEphemeralKeyRequest, JournalistEphemeralKeyResponse, JournalistSetupRequest,
    JournalistSetupResponse, NewsroomSetupRequest, SignedJournalistEnrollmentBundle,
};

use securedrop_protocol_minimal::api::{
    Api, ApplicationCallback, DefaultProtocol, JournalistApi, NetworkError,
};

pub struct StubGuiCallback;
impl ApplicationCallback for StubGuiCallback {
    // Ignore gui callbacks for testing
    fn on_result<T>(data: ClientApplicationData<T>) {}
}

pub(crate) struct MockApi<'a>(RefCell<&'a mut Server>);

// The mock app has the lifetime of the mockserver for test purposes
impl MockApi<'_> {
    pub(crate) fn new(s: &mut Server) -> MockApi<'_> {
        MockApi(RefCell::new(s))
    }
}

// "network" api impl that directly interacts with server
impl Api for MockApi<'_> {
    fn request_keys(
        &self,
    ) -> Result<securedrop_protocol_minimal::wire::core::WelcomeBundle, NetworkError> {
        self.0.borrow().handle_welcome()
    }

    fn fetch_challenges(
        &self,
        req: securedrop_protocol_minimal::wire::core::MessageChallengeFetchRequest,
    ) -> Result<securedrop_protocol_minimal::wire::core::MessageChallengeFetchResponse, NetworkError>
    {
        self.0.borrow_mut().handle_request_challenges(req)
    }

    fn fetch_message(
        &self,
        req: securedrop_protocol_minimal::wire::core::MessageFetchRequest,
    ) -> Result<Option<securedrop_protocol_minimal::Envelope>, NetworkError> {
        Ok(self.0.borrow().handle_message_fetch(req)?)
    }

    fn submit_message(
        &self,
        req: securedrop_protocol_minimal::Envelope,
    ) -> Result<(), NetworkError> {
        self.0.borrow_mut().handle_message_submit(req);
        Ok(())
    }

    fn request_message_keys(&self) -> Result<Vec<JournalistEphemeralKeys>, NetworkError> {
        self.0.borrow_mut().serve_journalist_ephemeral_keys()
    }
}

impl JournalistApi for MockApi<'_> {
    fn post_enrollment_request(
        &self,
        signed: SignedJournalistEnrollmentBundle,
    ) -> Result<JournalistSetupResponse, anyhow::Error> {
        self.0.borrow_mut().add_journalist_to_roster(signed)
    }

    fn post_ephemeral_key_request(
        &self,
        kr: securedrop_protocol_minimal::wire::setup::JournalistEphemeralKeyRequest,
    ) -> Result<JournalistEphemeralKeyResponse, anyhow::Error> {
        self.0.borrow_mut().upload_journalist_ephemeral_keys(kr)
    }

    // Simulate offline signing phase. Server signs enrollment.
    #[cfg(feature = "testing")]
    fn request_signing_test_only(
        &self,
        request: JournalistSetupRequest,
    ) -> Result<SignedJournalistEnrollmentBundle, Error> {
        self.0.borrow_mut().sign_journalist_enrollment(request)
    }
}

pub fn mock_app(
    vk: VerifyingKey,
    backend: &mut Server,
) -> ApplicationCore<MockApi<'_>, DefaultProtocol, StubGuiCallback, ThreadRng> {
    let mock_api = MockApi::new(backend);

    ApplicationCore::new(
        mock_api,
        DefaultProtocol {},
        StubGuiCallback {},
        rand::rng(),
    )
}
