use std::io::{self, IsTerminal, Write};

use anyhow::{Context, Result, anyhow};
use rand::rngs::ThreadRng;
use reqwest::blocking::Response;
use securedrop_protocol_minimal::VerifyingKey;

use securedrop_protocol_minimal::api::{
    Api, ApplicationCallback, ApplicationCore, DefaultProtocol, HasRng, JournalistApi,
};
use securedrop_protocol_minimal::wire::core::MessageChallengeFetchResponse;
use serde::Serialize;

pub(crate) struct IgnoreGuiCallbacks;
impl ApplicationCallback for IgnoreGuiCallbacks {
    fn on_result<T>(data: securedrop_protocol_minimal::api::ClientApplicationData<T>) {
        // We don't have a gui so we don't care
    }
}

// Demonstration API implementation using reqwest::blocking::Client
pub(crate) struct DemoApi<'a> {
    client: reqwest::blocking::Client,
    server: &'a str,
}

impl DemoApi<'_> {
    fn get<T: serde::de::DeserializeOwned>(&self, route: &str, err: &str) -> Result<T> {
        let url = format!("{}/{route}", self.server);
        let res = self
            .client
            .get(&url)
            .send()
            .with_context(|| format!("get from {url}"))?
            .error_for_status()
            .with_context(|| err.to_string())?
            .json::<T>()?;

        Ok(res)
    }

    fn post<T: serde::de::DeserializeOwned, P: Serialize>(
        &self,
        route: &str,
        err: &str,
        payload: Option<P>,
    ) -> Result<T> {
        let url = format!("{}/{route}", self.server);
        let mut req = self.client.post(&url).json(&payload);

        if let Some(body) = payload {
            req = req.json(&body);
        }

        let res = req
            .send()
            .with_context(|| format!("posting to {url}"))?
            .error_for_status()
            .with_context(|| err.to_string())?
            .json::<T>()?;

        Ok(res)
    }

    fn post_for_status<P: Serialize>(&self, route: &str, err: &str, payload: P) -> Result<()> {
        let url = format!("{}/{route}", self.server);
        let res = self
            .client
            .post(&url)
            .json(&payload)
            .send()
            .with_context(|| format!("post to {url} (response body ignored)"))?
            .error_for_status()
            .with_context(|| err.to_string())?;
        Ok(())
    }
}

impl Api for DemoApi<'_> {
    fn request_keys(
        &self,
    ) -> std::prelude::v1::Result<
        securedrop_protocol_minimal::wire::core::WelcomeBundle,
        securedrop_protocol_minimal::api::NetworkError,
    > {
        self.get("welcome", "newsroom rejected welcome request")
    }

    fn request_message_keys(
        &self,
    ) -> std::prelude::v1::Result<
        Vec<securedrop_protocol_minimal::wire::core::JournalistEphemeralKeys>,
        securedrop_protocol_minimal::api::NetworkError,
    > {
        self.get(
            "journalists/keys",
            "newsroom rejected ephemeral key request",
        )
    }

    fn fetch_challenges(
        &self,
        req: securedrop_protocol_minimal::wire::core::MessageChallengeFetchRequest,
    ) -> std::prelude::v1::Result<
        securedrop_protocol_minimal::wire::core::MessageChallengeFetchResponse,
        securedrop_protocol_minimal::api::NetworkError,
    > {
        self.get("challenges", "newsroom rejected challenge request")
    }

    fn fetch_message(
        &self,
        req: securedrop_protocol_minimal::wire::core::MessageFetchRequest,
    ) -> std::prelude::v1::Result<
        Option<securedrop_protocol_minimal::Envelope>,
        securedrop_protocol_minimal::api::NetworkError,
    > {
        let route = &format!("messages/{0}", req.message_id);
        self.get(route, "newsroom rejected message download")
    }

    fn submit_message(
        &self,
        req: securedrop_protocol_minimal::Envelope,
    ) -> std::prelude::v1::Result<(), securedrop_protocol_minimal::api::NetworkError> {
        self.post("messages", "newsroom rejected envelope", Some(&req))
    }
}

impl JournalistApi for DemoApi<'_> {
    fn post_enrollment_request(
        &self,
        signed: securedrop_protocol_minimal::wire::setup::SignedJournalistEnrollmentBundle,
    ) -> Result<securedrop_protocol_minimal::wire::setup::JournalistSetupResponse, anyhow::Error>
    {
        self.post(
            "newsroom/journalists/enroll",
            "newsroom rejected enrollment",
            Some(&signed),
        )
    }

    fn post_ephemeral_key_request(
        &self,
        kr: securedrop_protocol_minimal::wire::setup::JournalistEphemeralKeyRequest,
    ) -> Result<
        securedrop_protocol_minimal::wire::setup::JournalistEphemeralKeyResponse,
        anyhow::Error,
    > {
        self.post(
            "newsroom/journalists/keys",
            "newsroom rejected keys",
            Some(&kr),
        )
    }

    #[cfg(feature = "testing")]
    fn request_signing_test_only(
        &self,
        request: securedrop_protocol_minimal::wire::setup::JournalistSetupRequest,
    ) -> Result<
        securedrop_protocol_minimal::wire::setup::SignedJournalistEnrollmentBundle,
        anyhow::Error,
    > {
        self.post(
            "newsroom/journalists/sign",
            "newsroom refused signing",
            Some(&request),
        )
    }
}

pub(crate) fn application<'a>(
    server: &'a str,
) -> ApplicationCore<DemoApi<'a>, DefaultProtocol, IgnoreGuiCallbacks, ThreadRng> {
    let api = DemoApi {
        client: reqwest::blocking::Client::new(),
        server,
    };
    ApplicationCore::new(api, DefaultProtocol {}, IgnoreGuiCallbacks {}, rand::rng())
}
