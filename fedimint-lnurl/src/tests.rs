use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

use crate::{
    InvoiceResponse, LnurlClient, LnurlError, LnurlResponse, PayResponse, VerifyResponse,
    parse_address, parse_lnurl,
};

/// Accepts one connection and hangs without sending anything.
async fn hanging_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.expect("accept");
        std::future::pending::<()>().await;
    });
    port
}

/// Accepts one connection and responds with a canned HTTP/1.1 JSON body.
async fn json_server(json: impl Into<String> + Send + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf).await;
        let body = json.into();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body,
        );
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.shutdown().await;
    });
    port
}

#[test]
fn parse_address_lud_16() {
    // The LUD-16 local part is `a-z0-9-_.`, plus `+` for tags.
    for (address, expected) in [
        (
            "satoshi@example.com",
            "https://example.com/.well-known/lnurlp/satoshi",
        ),
        (
            "satoshi+tag@example.com",
            "https://example.com/.well-known/lnurlp/satoshi+tag",
        ),
        (
            "user-name_1@my-domain.co.uk",
            "https://my-domain.co.uk/.well-known/lnurlp/user-name_1",
        ),
        (
            "a@xn--bcher-kva.de",
            "https://xn--bcher-kva.de/.well-known/lnurlp/a",
        ),
        // Only `.` and `..` are dot segments; longer runs are ordinary.
        (
            "...@example.com",
            "https://example.com/.well-known/lnurlp/...",
        ),
    ] {
        assert_eq!(parse_address(address).unwrap(), expected);
    }
}

#[test]
fn parse_address_rejects_addresses_that_move_the_request() {
    for address in [
        // Path, query and fragment on an arbitrary host. A fragment is the
        // worst of the three: it swallows the well-known path entirely.
        "a@example.com/other?x=",
        "a@example.com?x=",
        "a@example.com#frag",
        "a@example.com\\evil.com",
        // `split_once` takes the first `@`, so this would put `b` in the
        // authority's userinfo position.
        "a@b@host",
        // Percent escapes and IDNA mappings both reach a host the typed
        // string does not name: `evil.com` and `example.com.evil.com`.
        "a@evil%2Ecom",
        "a@example.com\u{3002}evil.com",
        // LUD-16 allows only lowercase in the local part.
        "Satoshi@example.com",
        "a@exam\u{200b}ple.com",
        // Dot segments resolve off the well-known path.
        "..@example.com",
        ".@example.com",
        "a/../b@example.com",
        // Authority syntax the address has no business carrying.
        "a@example.com:8080",
        "a@[::1]",
        // Whitespace and control characters.
        "a @example.com",
        "a\u{0}@example.com",
    ] {
        assert_eq!(parse_address(address), None, "accepted {address:?}");
    }
}

#[test]
fn parse_lnurl_official_test_vector_lud_01() {
    let lnurl = "LNURL1DP68GURN8GHJ7UM9WFMXJCM99E3K7MF0V9CXJ0M385EKVCENXC6R2C35XVUKXEFCV5MKVV34X5EKZD3EV56NYD3HXQURZEPEXEJXXEPNXSCRVWFNV9NXZCN9XQ6XYEFHVGCXXCMYXYMNSERXFQ5FNS";
    let expected = "https://service.com/api?q=3fc3645b439ce8e7f2553a69e5267081d96dcd340693afabe04be7b0ccd178df";

    assert_eq!(parse_lnurl(lnurl).unwrap(), expected);
}

#[test]
fn parse_pay_response_lud_06() {
    let json = r#"{
        "callback": "https://example.com/lnurl/pay/callback",
        "maxSendable": 100000000,
        "minSendable": 1000,
        "metadata": "[[\"text/plain\",\"Pay to example.com\"]]",
        "tag": "payRequest"
    }"#;

    let response: LnurlResponse<PayResponse> = serde_json::from_str(json).unwrap();

    let pay = response.into_result().unwrap();

    assert_eq!(pay.tag, "payRequest");
    assert_eq!(pay.callback, "https://example.com/lnurl/pay/callback");
    assert_eq!(pay.min_sendable, 1000);
    assert_eq!(pay.max_sendable, 100000000);
}

#[test]
fn serialize_invoice_response_lud_06() {
    let invoice = "lnbc20m1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqhp58yjmdan79s6qqdhdzgynm4zwqd5d7xmw5fk98klysy043l2ahrqsfpp3qjmp7lwpagxun9pygexvgpjdc4jdj85fr9yq20q82gphp2nflc7jtzrcazrra7wwgzxqc8u7754cdlpfrmccae92qgzqvzq2ps8pqqqqqqpqqqqq9qqqvpeuqafqxu92d8lr6fvg0r5gv0heeeqgcrqlnm6jhphu9y00rrhy4grqszsvpcgpy9qqqqqqgqqqqq7qqzq9qrsgqdfjcdk6w3ak5pca9hwfwfh63zrrz06wwfya0ydlzpgzxkn5xagsqz7x9j4jwe7yj7vaf2k9lqsdk45kts2fd0fkr28am0u4w95tt2nsq76cqw0";

    let response = InvoiceResponse {
        pr: invoice.parse().unwrap(),
        routes: vec![],
        verify: Some("https://example.com/verify/abc".to_string()),
    };

    let json = serde_json::to_value(LnurlResponse::Ok(response)).unwrap();

    assert_eq!(json["pr"], invoice);
    // LUD-06 requires the routes field to be present as an empty array
    assert_eq!(json["routes"], serde_json::json!([]));
    assert_eq!(json["verify"], "https://example.com/verify/abc");
}

#[test]
fn parse_invoice_response_without_routes() {
    let json = r#"{
        "pr": "lnbc20m1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqhp58yjmdan79s6qqdhdzgynm4zwqd5d7xmw5fk98klysy043l2ahrqsfpp3qjmp7lwpagxun9pygexvgpjdc4jdj85fr9yq20q82gphp2nflc7jtzrcazrra7wwgzxqc8u7754cdlpfrmccae92qgzqvzq2ps8pqqqqqqpqqqqq9qqqvpeuqafqxu92d8lr6fvg0r5gv0heeeqgcrqlnm6jhphu9y00rrhy4grqszsvpcgpy9qqqqqqgqqqqq7qqzq9qrsgqdfjcdk6w3ak5pca9hwfwfh63zrrz06wwfya0ydlzpgzxkn5xagsqz7x9j4jwe7yj7vaf2k9lqsdk45kts2fd0fkr28am0u4w95tt2nsq76cqw0",
        "verify": null
    }"#;

    let response: LnurlResponse<InvoiceResponse> = serde_json::from_str(json).unwrap();

    let invoice = response.into_result().unwrap();

    assert!(invoice.routes.is_empty());
    assert!(invoice.verify.is_none());
}

#[test]
fn parse_error_response() {
    let json = r#"{"status": "ERROR", "reason": "Invalid request"}"#;

    let response: LnurlResponse<PayResponse> = serde_json::from_str(json).unwrap();

    assert_eq!(response.into_result().unwrap_err(), "Invalid request");
}

#[test]
fn serialize_verify_response_lud_21() {
    let json = serde_json::to_value(LnurlResponse::Ok(VerifyResponse::pending())).unwrap();

    // LUD-21 responses carry an explicit "OK" status alongside the payment
    // state
    assert_eq!(json["status"], "OK");
    assert_eq!(json["settled"], false);
    assert_eq!(json["preimage"], serde_json::Value::Null);

    let json =
        serde_json::to_value(LnurlResponse::Ok(VerifyResponse::settled([0x42; 32]))).unwrap();

    assert_eq!(json["status"], "OK");
    assert_eq!(json["settled"], true);
    assert_eq!(json["preimage"], "42".repeat(32));
}

#[test]
fn parse_verify_response_lud_21() {
    let json = r#"{
        "status": "OK",
        "settled": true,
        "preimage": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }"#;

    let response: LnurlResponse<VerifyResponse> = serde_json::from_str(json).unwrap();

    let verify = response.into_result().unwrap();

    assert!(verify.settled);
    assert!(verify.preimage.is_some());
}

const PAY_JSON: &str = r#"{"tag":"payRequest","callback":"http://127.0.0.1:1/cb","metadata":"[]","minSendable":1000,"maxSendable":100000000}"#;

/// Accepts one connection, sends valid headers promptly, then withholds the
/// rest of the body.
async fn stalled_body_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"tag\"",
            )
            .await;
        std::future::pending::<()>().await;
    });
    port
}

/// Serves keep-alive responses on every connection and counts how many
/// connections were accepted.
async fn keep_alive_server(json: &'static str) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.expect("accept");
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while stream.read(&mut buf).await.is_ok_and(|n| n > 0) {
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{json}",
                        json.len(),
                    );
                    if stream.write_all(response.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, accepted)
}

async fn within_bound<T>(fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .expect("request exceeded bounded test timeout")
}

fn pay_response(callback: String) -> PayResponse {
    PayResponse {
        tag: "payRequest".to_string(),
        callback,
        metadata: "[]".to_string(),
        min_sendable: 1000,
        max_sendable: 100_000_000,
    }
}

#[tokio::test]
async fn hanging_server_times_out_on_every_method() {
    let client = LnurlClient::with_timeout(Duration::from_millis(500));

    let port = hanging_server().await;
    let err = within_bound(client.request(&format!("http://127.0.0.1:{port}/lnurl")))
        .await
        .expect_err("server never responds");
    assert!(err.is_timeout(), "{err:?}");

    let port = hanging_server().await;
    let pay = pay_response(format!("http://127.0.0.1:{port}/cb"));
    let err = within_bound(client.get_invoice(&pay, 1000))
        .await
        .expect_err("server never responds");
    assert!(err.is_timeout(), "{err:?}");

    let port = hanging_server().await;
    let err = within_bound(client.verify_invoice(&format!("http://127.0.0.1:{port}/verify")))
        .await
        .expect_err("server never responds");
    assert!(err.is_timeout(), "{err:?}");
}

#[tokio::test]
async fn stalled_body_is_a_timeout_not_a_decode_error() {
    let client = LnurlClient::with_timeout(Duration::from_millis(500));

    let port = stalled_body_server().await;
    let err = within_bound(client.request(&format!("http://127.0.0.1:{port}/lnurl")))
        .await
        .expect_err("body never completes");
    assert!(err.is_timeout(), "{err:?}");

    let port = stalled_body_server().await;
    let pay = pay_response(format!("http://127.0.0.1:{port}/cb"));
    let err = within_bound(client.get_invoice(&pay, 1000))
        .await
        .expect_err("body never completes");
    assert!(err.is_timeout(), "{err:?}");

    let port = stalled_body_server().await;
    let err = within_bound(client.verify_invoice(&format!("http://127.0.0.1:{port}/verify")))
        .await
        .expect_err("body never completes");
    assert!(err.is_timeout(), "{err:?}");
}

#[tokio::test]
async fn invalid_json_is_a_decode_error() {
    let port = json_server("not json").await;
    let client = LnurlClient::new();

    let err = client
        .request(&format!("http://127.0.0.1:{port}/lnurl"))
        .await
        .expect_err("body is not json");

    assert!(matches!(err, LnurlError::Decode(_)), "{err:?}");
}

#[tokio::test]
async fn refused_connection_is_a_connect_error_without_url() {
    // Bind then drop, so the port is known to refuse connections.
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        listener.local_addr().expect("local_addr").port()
    };
    let client = LnurlClient::with_timeout(Duration::from_secs(5));

    let err = client
        .request(&format!("http://127.0.0.1:{port}/private/path"))
        .await
        .expect_err("connection refused");

    assert!(
        matches!(err, LnurlError::Http(ref e) if e.is_connect()),
        "{err:?}"
    );
    assert!(!err.is_timeout(), "{err:?}");
    assert!(!format!("{err:?}").contains("/private/path"), "{err:?}");
    assert!(!err.to_string().contains("/private/path"), "{err}");
}

#[tokio::test]
async fn client_reuses_one_connection_across_requests() {
    let (port, accepted) = keep_alive_server(PAY_JSON).await;
    let client = LnurlClient::new();
    let url = format!("http://127.0.0.1:{port}/lnurl");

    client.request(&url).await.expect("first request");
    client.request(&url).await.expect("second request");

    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}
