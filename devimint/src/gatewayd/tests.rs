use std::cell::Cell;
use std::future::{pending, ready};
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::{ExitStatus, Output};
use std::time::Duration;

use fedimint_core::secp256k1::PublicKey;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpSocket};

use super::wait_for_lightning_pubkey;

const PUBKEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn output(code: i32, stdout: impl AsRef<[u8]>, stderr: impl AsRef<[u8]>) -> Output {
    Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: stdout.as_ref().to_vec(),
        stderr: stderr.as_ref().to_vec(),
    }
}

fn success(response: &Value) -> Output {
    output(0, response.to_string(), "")
}

#[tokio::test]
async fn waits_for_a_public_key_in_either_response_format() {
    for [disconnected, connected] in [
        [
            json!({"lightning_info": "not_connected"}),
            json!({"lightning_info": {"connected": {"public_key": PUBKEY}}}),
        ],
        [
            json!({"lightning_pub_key": null}),
            json!({"lightning_pub_key": PUBKEY}),
        ],
    ] {
        let first = Cell::new(true);
        let key = wait_for_lightning_pubkey(Duration::from_secs(5), None, || {
            ready(Ok(success(if first.replace(false) {
                &disconnected
            } else {
                &connected
            })))
        })
        .await
        .unwrap();
        assert_eq!(key, PUBKEY.parse::<PublicKey>().unwrap());
    }
}

#[tokio::test]
async fn fails_without_retrying_malformed_responses() {
    for (response, field) in [
        (json!({}), "lightning_pub_key"),
        (json!({"lightning_pub_key": 7}), "lightning_pub_key"),
        (
            json!({"lightning_info": "unexpected"}),
            "lightning_info.connected.public_key",
        ),
        (
            json!({"lightning_info": {"connected": {}}}),
            "lightning_info.connected.public_key",
        ),
        (
            json!({"lightning_info": {"connected": {}}, "lightning_pub_key": PUBKEY}),
            "lightning_info.connected.public_key",
        ),
        (
            json!({"lightning_info": {"connected": {"public_key": null}}}),
            "lightning_info.connected.public_key",
        ),
        (
            json!({"lightning_info": {"connected": {"public_key": "invalid-key"}}}),
            "lightning_info.connected.public_key",
        ),
    ] {
        let attempts = Cell::new(0);
        let error = wait_for_lightning_pubkey(Duration::from_secs(5), None, || {
            attempts.set(attempts.get() + 1);
            ready(Ok(success(&response)))
        })
        .await
        .unwrap_err()
        .to_string();
        assert_eq!(attempts.get(), 1);
        assert!(error.contains(field), "{error}");
        assert!(!error.contains("invalid-key"), "{error}");
    }
}

#[tokio::test]
async fn retries_transient_cli_failures_before_lightning_connects() {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    // Keep the port allocated, but don't listen, so a failed TCP connect
    // confirms the HTTP startup failure without depending on a port race.
    let refused = Some(socket.local_addr().unwrap());
    for transient in [
        output(
            2,
            r#"{"code":"connection_failed","error":"Transport error"}"#,
            "",
        ),
        output(6, r#"{"code":"timeout","error":"Request timed out"}"#, ""),
        output(
            1,
            r#"{"code":"internal","error":"Unspecified server error: error sending request for url (http://127.0.0.1:1234/v1/info): client error (Connect): tcp connect error: Connection refused (os error 111)"}"#,
            "",
        ),
        output(
            1,
            r#"{"code":"internal","error":"Unspecified server error: error sending request for url (http://127.0.0.1:1234/v1/info)"}"#,
            "",
        ),
        output(
            1,
            "",
            "Error: Unspecified server error: error sending request for url (http://127.0.0.1:1234/v1/info)\nCaused by\n",
        ),
        output(
            1,
            "",
            "Error: error sending request for url (http://127.0.0.1:1234/v1/info)\nCaused by\n    tcp connect error\n    Connection refused (os error 111)\n",
        ),
    ] {
        let attempts = Cell::new(0);
        let key = wait_for_lightning_pubkey(Duration::from_secs(5), refused, || {
            let attempt = attempts.get();
            attempts.set(attempt + 1);
            ready(Ok(match attempt {
                0 => transient.clone(),
                1 => success(&json!({"lightning_info": "not_connected"})),
                _ => success(&json!({"lightning_info": {"connected": {"public_key": PUBKEY}}})),
            }))
        })
        .await
        .unwrap();
        assert_eq!(key, PUBKEY.parse::<PublicKey>().unwrap());
        assert_eq!(attempts.get(), 3);
    }
}

#[tokio::test]
async fn distinguishes_refusal_from_ambiguous_http_failure_when_now_listening() {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listening = Some(socket.local_addr().unwrap());
    let ambiguous = output(
        1,
        r#"{"code":"internal","error":"Unspecified server error: error sending request for url (http://127.0.0.1:1234/v1/info)"}"#,
        "",
    );
    let refused = output(
        1,
        r#"{"code":"internal","error":"Unspecified server error: error sending request for url (http://127.0.0.1:1234/v1/info): client error (Connect): tcp connect error: Connection refused (os error 111)"}"#,
        "",
    );
    let ready_output = success(&json!({"lightning_pub_key": PUBKEY}));
    for (outputs, succeeds) in [
        (vec![ambiguous.clone(), ready_output.clone()], true),
        (vec![ambiguous.clone(), ambiguous], false),
        (vec![refused.clone(), refused, ready_output], true),
    ] {
        let attempts = Cell::new(0);
        let key = wait_for_lightning_pubkey(Duration::from_secs(5), listening, || {
            let attempt = attempts.get();
            attempts.set(attempt + 1);
            ready(Ok(outputs[attempt].clone()))
        })
        .await;
        if succeeds {
            assert_eq!(key.unwrap(), PUBKEY.parse::<PublicKey>().unwrap());
        } else {
            assert!(key.unwrap_err().to_string().contains("exited with"));
        }
        assert_eq!(attempts.get(), outputs.len());
    }
}

#[tokio::test]
async fn does_not_retry_permanent_cli_failures() {
    for (response, expected) in [
        (
            output(
                3,
                r#"{"code":"auth_failed","error":"sensitive output"}"#,
                "",
            ),
            "exited with",
        ),
        (
            output(
                1,
                r#"{"code":"internal","error":"Invalid request: HTTP request returned unexpected status: 401 Unauthorized"}"#,
                "",
            ),
            "exited with",
        ),
        (
            output(1, "", "Error: Bad status returned 401 Unauthorized\n"),
            "exited with",
        ),
        (
            output(2, "", "error: unexpected argument 'info'\n"),
            "exited with",
        ),
        (output(0, "sensitive output", ""), "invalid JSON"),
    ] {
        let attempts = Cell::new(0);
        let error = wait_for_lightning_pubkey(Duration::from_secs(5), None, || {
            attempts.set(attempts.get() + 1);
            ready(Ok(response.clone()))
        })
        .await
        .unwrap_err()
        .to_string();
        assert_eq!(attempts.get(), 1);
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("sensitive output"), "{error}");
    }

    let attempts = Cell::new(0);
    let error = wait_for_lightning_pubkey(Duration::from_secs(5), None, || {
        attempts.set(attempts.get() + 1);
        ready(Err(io::Error::new(
            io::ErrorKind::NotFound,
            "sensitive path",
        )))
    })
    .await
    .unwrap_err()
    .to_string();
    assert_eq!(attempts.get(), 1);
    assert!(error.contains("Could not run gateway-cli info"), "{error}");
    assert!(!error.contains("sensitive path"), "{error}");
}

#[tokio::test]
async fn times_out_if_disconnected_or_info_does_not_return() {
    let timeout = Duration::from_millis(20);
    let disconnected = wait_for_lightning_pubkey(timeout, None, || {
        ready(Ok(success(&json!({"lightning_info": "not_connected"}))))
    })
    .await
    .unwrap_err();
    let unreachable = wait_for_lightning_pubkey(timeout, None, || {
        ready(Ok(output(2, r#"{"code":"connection_failed"}"#, "")))
    })
    .await
    .unwrap_err();
    let hung = wait_for_lightning_pubkey(timeout, None, pending)
        .await
        .unwrap_err();
    for error in [disconnected, unreachable, hung] {
        assert!(error.to_string().contains("Timed out"));
    }
}
