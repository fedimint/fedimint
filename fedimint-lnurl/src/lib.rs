use std::time::Duration;

use bech32::{Bech32, Hrp};
use lightning_invoice::Bolt11Invoice;
use serde::{Deserialize, Serialize};
use serde_with::hex::Hex;
use serde_with::serde_as;
/// Generic LNURL response wrapper that handles the error case.
/// Successful responses deserialize directly into `Ok(T)`, while error
/// responses with `{"status": "ERROR", "reason": "..."}` fall back to `Error`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LnurlResponse<T> {
    Ok(T),
    Error { status: String, reason: String },
}

impl<T> LnurlResponse<T> {
    pub fn error(reason: impl Into<String>) -> Self {
        Self::Error {
            status: "ERROR".to_string(),
            reason: reason.into(),
        }
    }

    pub fn into_result(self) -> Result<T, String> {
        match self {
            Self::Ok(data) => Ok(data),
            Self::Error { reason, .. } => Err(reason),
        }
    }
}

/// Decode a bech32-encoded LNURL string to a URL string
pub fn parse_lnurl(s: &str) -> Option<String> {
    let (hrp, data) = bech32::decode(&s.to_lowercase()).ok()?;

    if hrp.as_str() != "lnurl" {
        return None;
    }

    String::from_utf8(data).ok()
}

/// Encode a URL as a bech32 LNURL string
pub fn encode_lnurl(url: &str) -> String {
    bech32::encode::<Bech32>(Hrp::parse("lnurl").expect("valid hrp"), url.as_bytes())
        .expect("encoding succeeds")
}

/// Parse a lightning address (user@domain) to its LNURL-pay endpoint URL
pub fn parse_address(s: &str) -> Option<String> {
    let (user, domain) = s.split_once('@')?;

    if user.is_empty() || domain.is_empty() {
        return None;
    }

    // Hold both halves to the characters LUD-16 allows. Rejecting the
    // structural ones is not enough: the URL parser percent-decodes and
    // IDNA-maps whatever it is handed, so `a@evil%2Ecom` and
    // `a@example.com\u{3002}evil.com` reach hosts the typed string never named.
    if !user
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_' | '+'))
    {
        return None;
    }

    if !domain
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return None;
    }

    // `.` and `..` are legal local parts but resolve away from
    // `/.well-known/lnurlp/`. Longer runs of dots stay ordinary segments.
    if matches!(user, "." | "..") {
        return None;
    }

    Some(format!("https://{domain}/.well-known/lnurlp/{user}"))
}

pub fn pay_request_tag() -> String {
    "payRequest".to_string()
}

/// LNURL-pay response (LUD-06)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayResponse {
    pub tag: String,
    pub callback: String,
    pub metadata: String,
    pub min_sendable: u64,
    pub max_sendable: u64,
}

/// Response when requesting an invoice from LNURL-pay callback
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvoiceResponse {
    /// The BOLT11 invoice
    pub pr: Bolt11Invoice,
    /// Vestigial routing hints, always empty in practice, but required by
    /// LUD-06. Defaulted when parsing since not all services send it.
    #[serde(default)]
    pub routes: Vec<serde_json::Value>,
    /// LUD-21 verify URL
    pub verify: Option<String>,
}

/// LUD-21 verify response
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyResponse {
    /// Always "OK" for successful responses per LUD-21. Defaulted when
    /// parsing since not all services send it.
    #[serde(default = "ok_status")]
    pub status: String,
    pub settled: bool,
    #[serde_as(as = "Option<Hex>")]
    pub preimage: Option<[u8; 32]>,
}

fn ok_status() -> String {
    "OK".to_string()
}

impl VerifyResponse {
    /// A LUD-21 response for a payment that has been settled
    pub fn settled(preimage: [u8; 32]) -> Self {
        Self {
            status: ok_status(),
            settled: true,
            preimage: Some(preimage),
        }
    }

    /// A LUD-21 response for a payment that is still pending
    pub fn pending() -> Self {
        Self {
            status: ok_status(),
            settled: false,
            preimage: None,
        }
    }
}

/// Default timeout applied to each LNURL HTTP request.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// A reusable HTTP client for LNURL requests.
///
/// Shares a [`reqwest::Client`] across calls so the connection pool is reused
/// on native targets. Every request applies a per-request timeout via
/// [`RequestBuilder::timeout`], which is also supported on WASM.
#[derive(Debug, Clone)]
pub struct LnurlClient {
    http: reqwest::Client,
    timeout: Duration,
}

impl Default for LnurlClient {
    fn default() -> Self {
        Self::new()
    }
}

impl LnurlClient {
    /// Creates a client with [`DEFAULT_TIMEOUT`].
    pub fn new() -> Self {
        Self::with_timeout(DEFAULT_TIMEOUT)
    }

    /// Creates a client with an explicit timeout.
    pub fn with_timeout(timeout: Duration) -> Self {
        Self::with_client_and_timeout(reqwest::Client::new(), timeout)
    }

    /// Creates a client with a custom [`reqwest::Client`] and timeout.
    pub fn with_client_and_timeout(http: reqwest::Client, timeout: Duration) -> Self {
        Self { http, timeout }
    }

    /// Fetches and parses an LNURL-pay metadata response from `url`.
    pub async fn request(&self, url: &str) -> Result<PayResponse, LnurlError> {
        self.get_json::<LnurlResponse<PayResponse>>(url)
            .await?
            .into_result()
            .map_err(LnurlError::Lnurl)
    }

    /// Fetches an invoice from the LNURL-pay callback URL in `response`.
    pub async fn get_invoice(
        &self,
        response: &PayResponse,
        amount_msat: u64,
    ) -> Result<InvoiceResponse, LnurlError> {
        if amount_msat < response.min_sendable {
            return Err(LnurlError::Lnurl(format!(
                "Minimum amount is {} sats",
                response.min_sendable / 1000
            )));
        }

        if amount_msat > response.max_sendable {
            return Err(LnurlError::Lnurl(format!(
                "Maximum amount is {} sats",
                response.max_sendable / 1000
            )));
        }

        let separator = if response.callback.contains('?') {
            '&'
        } else {
            '?'
        };

        let callback_url = format!("{}{}amount={}", response.callback, separator, amount_msat);

        let invoice = self
            .get_json::<LnurlResponse<InvoiceResponse>>(&callback_url)
            .await?
            .into_result()
            .map_err(LnurlError::Lnurl)?;

        if invoice.pr.amount_milli_satoshis() != Some(amount_msat) {
            return Err(LnurlError::Lnurl(
                "Invoice amount does not match requested amount".to_string(),
            ));
        }

        Ok(invoice)
    }

    /// Verifies a payment via LUD-21 at `url`.
    pub async fn verify_invoice(&self, url: &str) -> Result<VerifyResponse, LnurlError> {
        self.get_json::<LnurlResponse<VerifyResponse>>(url)
            .await?
            .into_result()
            .map_err(LnurlError::Lnurl)
    }

    /// GETs `url` and decodes the body as JSON, with the timeout covering both
    /// sending the request and reading the body.
    async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, LnurlError> {
        let response = self
            .http
            .get(url)
            .timeout(self.timeout)
            .send()
            .await
            .map_err(LnurlError::from_transport)?;

        // Read the body separately from decoding it, so a stalled body is
        // reported as a timeout rather than a JSON decode failure.
        let body = response
            .bytes()
            .await
            .map_err(LnurlError::from_transport_body)?;

        serde_json::from_slice(&body).map_err(LnurlError::Decode)
    }
}

/// Error returned by [`LnurlClient`] methods.
///
/// Errors never carry the request URL, since LNURL callback and verify URLs
/// can embed private paths that callers might log.
#[derive(Debug, thiserror::Error)]
pub enum LnurlError {
    /// The request deadline passed, either before the response headers arrived
    /// or while the body was being read.
    #[error("request timed out")]
    Timeout,

    /// Network-level failure: DNS, TLS, connection, or reading the response.
    #[error("HTTP error: {0}")]
    Http(reqwest::Error),

    /// The response body was not valid for the expected LNURL type.
    #[error("invalid response: {0}")]
    Decode(serde_json::Error),

    /// Application-level error returned by the LNURL server.
    #[error("{0}")]
    Lnurl(String),
}

impl LnurlError {
    /// Whether the request failed because the deadline passed.
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout)
    }

    fn from_transport(e: reqwest::Error) -> Self {
        if e.is_timeout() {
            Self::Timeout
        } else {
            Self::Http(e.without_url())
        }
    }

    /// Like [`Self::from_transport`], for errors raised while reading the
    /// body. reqwest's wasm backend wraps the aborted read of a body that
    /// outlived the deadline as a decode error, so that is a timeout here too.
    /// Actual JSON decoding happens afterwards and is reported as
    /// [`Self::Decode`].
    fn from_transport_body(e: reqwest::Error) -> Self {
        if e.is_timeout() || (cfg!(target_arch = "wasm32") && e.is_decode()) {
            Self::Timeout
        } else {
            Self::Http(e.without_url())
        }
    }
}

#[cfg(test)]
mod tests;
