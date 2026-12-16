use std::io::{self, IsTerminal, Write};

use anyhow::{Context, Result, anyhow};
use rand::rngs::ThreadRng;
use reqwest::blocking::Response;
use securedrop_protocol_minimal::VerifyingKey;

use securedrop_protocol_minimal::api::{
    Api, ApplicationCallback, ApplicationCore, DefaultProtocol, HasRng,
};
use serde::Serialize;

pub(crate) struct IgnoreGuiCallbacks;
impl ApplicationCallback for IgnoreGuiCallbacks {
    fn on_result<T>(data: securedrop_protocol_minimal::api::ClientApplicationData<T>) {
        // We don't have a GUI, so we skip this
    }
}

// Example of a basic API implememntation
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
        payload: P,
    ) -> Result<T> {
        let url = format!("{}/{route}", self.server);
        let res = self
            .client
            .post(&url)
            .json(&payload)
            .send()
            .with_context(|| format!("post to {url}"))?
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
        self.post(
            &format!("messages/{0}", req.message_id),
            "newsroom rejected message download",
            None::<&()>,
        )
    }

    fn submit_message(
        &self,
        req: securedrop_protocol_minimal::Envelope,
    ) -> std::prelude::v1::Result<(), securedrop_protocol_minimal::api::NetworkError> {
        self.post_for_status("messages", "newsroom rejected envelope", req)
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

/// Obtain the source passphrase without persisting it: prefer the
/// `SOURCE_PASSPHRASE` environment variable, otherwise prompt on stdin.
pub(crate) fn read_passphrase() -> Result<String> {
    if let Ok(p) = std::env::var("SOURCE_PASSPHRASE") {
        if !p.trim().is_empty() {
            return Ok(p);
        }
    }
    if io::stdin().is_terminal() {
        eprint!("Enter source passphrase: ");
        io::stderr().flush().ok();
    }
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .context("reading passphrase from stdin")?;
    Ok(line)
}

pub(crate) fn parse_fpf_vk(fpf_vk_hex: &str) -> Result<VerifyingKey> {
    let mut fpf_vk_bytes = [0u8; VerifyingKey::LEN];
    hex::decode_to_slice(fpf_vk_hex.trim(), &mut fpf_vk_bytes)
        .map_err(|e| anyhow!(e))
        .context("parsing FPF verifying key")?;
    Ok(VerifyingKey::from_bytes(fpf_vk_bytes))
}
