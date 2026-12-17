use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use qrcode::QrCode;
use qrcode::render::svg;
use serde::Serialize;

use crate::components::error_card;

/// Raw URL-encoded form extractor that never fails with a bare Axum HTTP 422
/// plain-text rejection. UI handlers validate fields explicitly and render
/// field-level errors while preserving all entered input values.
#[derive(Debug, Default, Clone)]
pub(crate) struct RawForm {
    fields: Vec<(String, String)>,
}

impl RawForm {
    pub(crate) fn get(&self, key: &str) -> &str {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.trim())
            .unwrap_or("")
    }

    pub(crate) fn get_raw(&self, key: &str) -> &str {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    }

    pub(crate) fn get_non_empty(&self, key: &str) -> Option<&str> {
        let value = self.get(key);
        if value.is_empty() { None } else { Some(value) }
    }

    pub(crate) fn get_bool(&self, key: &str) -> bool {
        matches!(
            self.get(key).to_ascii_lowercase().as_str(),
            "true" | "1" | "on" | "yes"
        )
    }
}

pub(crate) struct RawFormRejection {
    accepts_json: bool,
    endpoint: String,
    reason: String,
}

impl IntoResponse for RawFormRejection {
    fn into_response(self) -> Response {
        if self.accepts_json {
            let body = serde_json::json!({
                "status": "error",
                "error": format!("Failed to read request body: {}", self.reason),
            });
            return (
                StatusCode::BAD_REQUEST,
                [(header::CONTENT_TYPE, "application/json")],
                body.to_string(),
            )
                .into_response();
        }

        let err = UiError::validation(
            "Could not read form submission",
            &self.endpoint,
            format!("The request body could not be read: {}", self.reason),
        );
        (
            StatusCode::BAD_REQUEST,
            Html(error_card(&err).into_string()),
        )
            .into_response()
    }
}

impl<S> FromRequest<S> for RawForm
where
    S: Send + Sync,
{
    type Rejection = RawFormRejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let endpoint = req.uri().path().to_owned();
        let accepts_json = req
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("application/json"));

        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|err| RawFormRejection {
                accepts_json,
                endpoint,
                reason: err.to_string(),
            })?;

        let fields = url::form_urlencoded::parse(&bytes)
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        Ok(Self { fields })
    }
}

/// Collection of per-field validation errors displayed inline next to inputs.
#[derive(Debug, Default, Clone)]
pub(crate) struct FieldErrors {
    errors: BTreeMap<String, String>,
}

impl FieldErrors {
    pub(crate) fn insert(&mut self, field: impl Into<String>, message: impl Into<String>) {
        self.errors.insert(field.into(), message.into());
    }

    pub(crate) fn get(&self, field: &str) -> Option<&str> {
        self.errors.get(field).map(String::as_str)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.errors.is_empty()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.errors.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

/// Structured user-facing error rendered inside UI error cards and forwarded to
/// the session Diagnostics drawer.
#[derive(Debug, Clone)]
pub(crate) struct UiError {
    pub(crate) title: String,
    pub(crate) summary: String,
    pub(crate) hint: Option<String>,
    pub(crate) technical_details: String,
    pub(crate) endpoint: String,
}

impl UiError {
    pub(crate) fn from_gateway_error(
        title: impl Into<String>,
        endpoint: impl Into<String>,
        raw_error: impl ToString,
    ) -> Self {
        let raw = raw_error.to_string();
        let hint = classify_error_hint(&raw);
        let summary = summarize_error(&raw);
        Self {
            title: title.into(),
            summary,
            hint,
            technical_details: raw,
            endpoint: endpoint.into(),
        }
    }

    pub(crate) fn validation(
        title: impl Into<String>,
        endpoint: impl Into<String>,
        summary: impl Into<String>,
    ) -> Self {
        let summary_str = summary.into();
        Self {
            title: title.into(),
            summary: summary_str.clone(),
            hint: Some("Check the highlighted fields below and try again.".to_owned()),
            technical_details: summary_str,
            endpoint: endpoint.into(),
        }
    }

    pub(crate) fn diagnostic_text(&self) -> String {
        let mut lines = vec![
            format!("Error: {}", self.title),
            format!("Endpoint: {}", self.endpoint),
            format!("Summary: {}", self.summary),
        ];
        if let Some(hint) = &self.hint {
            lines.push(format!("Hint: {hint}"));
        }
        lines.push(format!("Details:\n{}", self.technical_details));
        lines.join("\n")
    }
}

fn summarize_error(raw: &str) -> String {
    let first_line = raw.lines().next().unwrap_or(raw).trim();
    if first_line.is_empty() {
        "The gateway returned an unexpected error.".to_owned()
    } else {
        first_line.to_owned()
    }
}

/// Maps well-known Gateway / Lightning / Bitcoin error strings to actionable
/// operator guidance without hiding the underlying technical details.
pub(crate) fn classify_error_hint(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();

    if lower.contains("bolt12") && lower.contains("lnd") {
        return Some(
            "External LND does not support BOLT12 offers. Use a BOLT11 invoice or switch to internal LDK."
                .to_owned(),
        );
    }
    if lower.contains("insufficient") || lower.contains("not enough") {
        return Some(
            "Check your spendable balance (unconfirmed UTXOs, channel anchor reserves, or on-chain fees can reduce the spendable amount below the total balance)."
                .to_owned(),
        );
    }
    if lower.contains("network") && (lower.contains("address") || lower.contains("mismatch")) {
        return Some(
            "The address or federation belongs to a different Bitcoin network than this gateway."
                .to_owned(),
        );
    }
    if lower.contains("already been registered") || lower.contains("already connected") {
        return Some("This federation is already connected to the gateway.".to_owned());
    }
    if lower.contains("receive") && lower.contains("disabled") {
        return Some(
            "Incoming Lightning receives are currently disabled in this federation's payment policy."
                .to_owned(),
        );
    }
    if lower.contains("send_fee_limit")
        || lower.contains("receive limit")
        || lower.contains("fees exceeded")
    {
        return Some(
            "Reduce the base fee or PPM rate so total fees stay within Fedimint's protocol fee limits."
                .to_owned(),
        );
    }
    if lower.contains("failedtoconnect")
        || lower.contains("not connected")
        || lower.contains("syncing")
    {
        return Some(
            "The Lightning backend is still syncing or disconnected. Wait for the top-bar status pill to report Running/Synced."
                .to_owned(),
        );
    }
    if lower.contains("mnemonic") || lower.contains("word") || lower.contains("checksum") {
        return Some(
            "Verify all 12 words are lowercase English BIP39 words in the exact order they were generated."
                .to_owned(),
        );
    }
    if lower.contains("connection refused") || lower.contains("peer") {
        return Some(
            "Confirm the peer is online and reachable at the given host:port, or connect to the peer first on Lightning -> Node & Peers."
                .to_owned(),
        );
    }

    None
}

#[derive(Serialize)]
struct ErrorTriggerPayload<'a> {
    title: &'a str,
    summary: &'a str,
    hint: &'a str,
    details: &'a str,
    endpoint: &'a str,
    #[serde(rename = "silentToast")]
    silent_toast: bool,
}

impl<'a> ErrorTriggerPayload<'a> {
    fn new(err: &'a UiError) -> Self {
        Self {
            title: &err.title,
            summary: &err.summary,
            hint: err.hint.as_deref().unwrap_or(""),
            details: &err.technical_details,
            endpoint: &err.endpoint,
            silent_toast: true,
        }
    }
}

/// Diagnostics drawer entry for `err` as JSON. Error cards carry it so that
/// app.js can log cards which are part of a page, where no `HX-Trigger` fires.
pub(crate) fn diagnostics_entry_json(err: &UiError) -> String {
    serde_json::json!(ErrorTriggerPayload::new(err)).to_string()
}

/// Builds an `HX-Trigger` JSON header value that logs a server-rendered inline
/// error into the client Diagnostics drawer without popping a duplicate toast.
pub(crate) fn hx_error_trigger(err: &UiError) -> String {
    serde_json::json!({
        "gw:error": ErrorTriggerPayload::new(err)
    })
    .to_string()
}

/// Response header that closes the action drawer and shows a toast.
///
/// It must fire after the swap: closing the drawer detaches the submitting
/// form, and htmx resolves out-of-band targets from that form's root, so
/// closing it first (`HX-Trigger`) silently drops the page updates.
pub(crate) fn close_drawer_and_toast(
    kind: &str,
    title: &str,
    message: &str,
) -> [(&'static str, String); 1] {
    let events = serde_json::json!({
        "gw:close-drawer": true,
        "gw:toast": {
            "kind": kind,
            "title": title,
            "message": message,
        }
    });
    [("HX-Trigger-After-Swap", events.to_string())]
}

/// Builds an `HX-Trigger` JSON header value to display a floating toast.
pub(crate) fn hx_toast_trigger(kind: &str, title: &str, message: &str) -> String {
    serde_json::json!({
        "gw:toast": {
            "kind": kind,
            "title": title,
            "message": message,
        }
    })
    .to_string()
}

/// Generates a scalable QR SVG safely without panicking on oversized inputs.
pub(crate) fn render_qr_svg(data: &str) -> Result<String, String> {
    let code = QrCode::new(data.as_bytes()).map_err(|err| err.to_string())?;
    let raw_svg = code.render::<svg::Color>().build();
    let responsive = raw_svg
        .replace("width=", "data-width=")
        .replace("height=", "data-height=");
    Ok(format!(
        r#"<svg style="width: 100%; height: 100%; display: block;">{responsive}</svg>"#
    ))
}
