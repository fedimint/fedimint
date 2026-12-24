use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fedimint_connectors::ConnectorRegistry;
use fedimint_core::PeerId;
use fedimint_core::config::{ClientConfig, GlobalClientConfig, PeerUrl};
use fedimint_core::endpoint_constants::CLIENT_CONFIG_ENDPOINT;
use fedimint_core::invite_code::InviteCode;
use fedimint_core::module::CORE_CONSENSUS_VERSION;
use fedimint_core::runtime::spawn;
use jsonrpsee::RpcModule;
use jsonrpsee::server::{Server, ServerHandle};
use jsonrpsee::types::ErrorObjectOwned;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use crate::api::{ClientConfigDownloadError, DynGlobalApi};
use crate::{
    download_from_invite_code, download_from_invite_code_within, try_download_client_config,
};

/// Forwards connections to `target`, delaying every chunk by `latency` in each
/// direction, like a guardian that is some way away.
async fn distant(target: SocketAddr, latency: Duration) -> SocketAddr {
    async fn forward(
        mut from: impl tokio::io::AsyncRead + Unpin,
        mut to: impl tokio::io::AsyncWrite + Unpin,
        latency: Duration,
    ) {
        let mut buf = vec![0; 64 * 1024];
        while let Ok(len @ 1..) = from.read(&mut buf).await {
            fedimint_core::runtime::sleep(latency).await;
            if to.write_all(&buf[..len]).await.is_err() {
                break;
            }
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("can bind");
    let addr = listener.local_addr().expect("is bound");
    spawn("distant guardian", async move {
        while let Ok((client, _)) = listener.accept().await {
            spawn("distant guardian connection", async move {
                let Ok(server) = TcpStream::connect(target).await else {
                    return;
                };
                let (client_read, client_write) = client.into_split();
                let (server_read, server_write) = server.into_split();
                tokio::select! {
                    () = forward(client_read, server_write, latency) => {}
                    () = forward(server_read, client_write, latency) => {}
                }
            });
        }
    });
    addr
}

/// Serves `config` the way a guardian does.
fn serve_config(server: Server, config: ClientConfig) -> ServerHandle {
    let mut module = RpcModule::new(config);
    module
        .register_method(CLIENT_CONFIG_ENDPOINT, |_, config, _| {
            serde_json::to_value(config).expect("config serializes")
        })
        .expect("method name is free");
    server.start(module)
}

/// Serves `config` like [`serve_config`], but answers the first request with an
/// error.
fn serve_config_after_an_error(server: Server, config: ClientConfig) -> ServerHandle {
    let mut module = RpcModule::new((config, AtomicBool::new(false)));
    module
        .register_method(CLIENT_CONFIG_ENDPOINT, |_, (config, asked), _| {
            if asked.swap(true, Ordering::Relaxed) {
                Ok(serde_json::to_value(config).expect("config serializes"))
            } else {
                Err(ErrorObjectOwned::owned(500, "not ready yet", None::<()>))
            }
        })
        .expect("method name is free");
    server.start(module)
}

/// The address of a guardian that is down: its port is taken, but nothing
/// listens on it. It refuses for as long as the socket lives.
fn refusing() -> (TcpSocket, SocketAddr) {
    let socket = TcpSocket::new_v4().expect("can open a socket");
    socket.bind(([127, 0, 0, 1], 0).into()).expect("can bind");
    let addr = socket.local_addr().expect("is bound");
    (socket, addr)
}

/// The address of a guardian that accepts connections and then never answers,
/// for as long as the listener lives.
async fn stalled() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("can bind");
    let addr = listener.local_addr().expect("is bound");
    (listener, addr)
}

/// Three guardians that answer after `latency`, and their addresses.
async fn working(latency: Duration) -> (Vec<Server>, Vec<SocketAddr>) {
    let mut servers = Vec::new();
    let mut addrs = Vec::new();
    for _ in 0..3 {
        let server = Server::builder()
            .build("127.0.0.1:0")
            .await
            .expect("can bind");
        addrs.push(distant(server.local_addr().expect("is bound"), latency).await);
        servers.push(server);
    }
    (servers, addrs)
}

/// The config of a federation of guardians at `addrs`, and an invite to it,
/// which lists the first two.
fn federation(addrs: &[SocketAddr]) -> (ClientConfig, InviteCode) {
    let api_endpoints = (0..)
        .zip(addrs)
        .map(|(peer, addr)| {
            (
                PeerId::from(peer),
                PeerUrl {
                    url: format!("ws://{addr}").parse().expect("valid url"),
                    name: peer.to_string(),
                },
            )
        })
        .collect();
    let config = ClientConfig {
        global: GlobalClientConfig {
            api_endpoints,
            broadcast_public_keys: None,
            consensus_version: CORE_CONSENSUS_VERSION,
            meta: BTreeMap::new(),
        },
        modules: BTreeMap::new(),
    };
    let invite = InviteCode::new_with_essential_num_guardians(
        &config
            .global
            .api_endpoints
            .iter()
            .map(|(peer, peer_url)| (*peer, peer_url.url.clone()))
            .collect(),
        config.calculate_federation_id(),
    );
    assert_eq!(
        invite.peers().into_keys().collect::<Vec<_>>(),
        [PeerId::from(0), PeerId::from(1)]
    );
    (config, invite)
}

async fn connectors() -> ConnectorRegistry {
    ConnectorRegistry::build_from_testing_env().bind().await
}

/// Downloads the config of a federation whose first guardian is at `first` and
/// whose others work, `latency` away.
async fn assert_downloads(first: SocketAddr, latency: Duration) {
    let (servers, mut addrs) = working(latency).await;
    addrs.insert(0, first);
    let (config, invite) = federation(&addrs);
    let _handles: Vec<_> = servers
        .into_iter()
        .map(|server| serve_config(server, config.clone()))
        .collect();
    let connectors = connectors().await;
    let (downloaded, _) = download_from_invite_code(&connectors, &invite)
        .await
        .expect("one listed guardian is up");
    assert_eq!(downloaded, config);

    // A single try is enough too.
    let api = DynGlobalApi::new(connectors.clone(), invite.peers(), None);
    let (downloaded, _) =
        try_download_client_config(&connectors, &api, invite.federation_id(), None)
            .await
            .expect("one listed guardian is up");
    assert_eq!(downloaded, config);
}

/// A listed guardian that is down refuses at once, before a working guardian
/// further away can answer. The download has to wait for the working one.
#[tokio::test(flavor = "multi_thread")]
async fn waits_for_the_guardian_that_is_up() {
    let (_socket, down) = refusing();
    assert_downloads(down, Duration::from_millis(400)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn does_not_wait_for_a_guardian_that_never_answers() {
    let (_listener, silent) = stalled().await;
    assert_downloads(silent, Duration::ZERO).await;
}

/// One listed guardian never answers and the other fails once: it is asked
/// again within the same download, without waiting for the silent one.
#[tokio::test(flavor = "multi_thread")]
async fn asks_a_guardian_again_while_another_never_answers() {
    let (_listener, silent) = stalled().await;
    let (servers, mut addrs) = working(Duration::ZERO).await;
    addrs.insert(0, silent);
    let (config, invite) = federation(&addrs);
    let mut servers = servers.into_iter();
    let fails_once = servers.next().expect("three guardians work");
    let _fails_once = serve_config_after_an_error(fails_once, config.clone());
    let _handles: Vec<_> = servers
        .map(|server| serve_config(server, config.clone()))
        .collect();
    let connectors = connectors().await;
    let (downloaded, _) =
        download_from_invite_code_within(&connectors, &invite, Duration::from_secs(10))
            .await
            .expect("the guardian that failed once answers the second time");
    assert_eq!(downloaded, config);
}

/// One listed guardian refuses and the other never answers: the download fails
/// instead of waiting forever.
#[tokio::test(flavor = "multi_thread")]
async fn gives_up_on_a_guardian_that_never_answers() {
    let (_socket, down) = refusing();
    let (_listener, silent) = stalled().await;
    let (_, invite) = federation(&[down, silent, down, down]);
    let connectors = connectors().await;
    let result = fedimint_core::runtime::timeout(
        Duration::from_secs(30),
        download_from_invite_code_within(&connectors, &invite, Duration::from_secs(3)),
    )
    .await
    .expect("the download ends by itself");
    assert!(matches!(result, Err(ClientConfigDownloadError::Timeout(_))));
}
