use fedimint_core::secp256k1::SecretKey;

use super::{
    IpFamilies, IrohApiListenerSettings, IrohApiListenersSettings, bind_iroh_api_endpoints,
    build_iroh_v1_endpoint, derive_iroh_v1_api_secret_key, guardian_connector_registry_builder,
};

/// A stale `--exact` filter in a child test process matches no test and still
/// succeeds, so check that the child actually ran its test.
fn ran_one_test(stdout: &[u8]) -> bool {
    String::from_utf8_lossy(stdout).contains("test result: ok. 1 passed")
}

#[test]
fn iroh_v1_api_key_derivation_is_stable() {
    let broadcast_sk = SecretKey::from_slice(&[1; 32]).expect("valid test key");
    assert_eq!(
        derive_iroh_v1_api_secret_key(&broadcast_sk)
            .public()
            .to_string(),
        "e4b678498c23a7444ac2daf4aed336e88c2fa51c10e973f4ec57ae493e25fcf3"
    );
}

#[tokio::test]
async fn guardian_ip_transport_option() -> anyhow::Result<()> {
    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use std::time::Duration;

    use fedimint_connectors::iroh_next_endpoint_url;
    use fedimint_core::envs::{
        FM_IROH_CONNECT_OVERRIDES_PLAIN_ENV, FM_IROH_DHT_ENABLE_ENV,
        FM_IROH_N0_DISCOVERY_ENABLE_ENV, FM_IROH_P2P_ENABLE_ENV, FM_IROH_RELAYS_ENABLE_ENV,
    };
    use fedimint_core::module::FEDIMINT_API_ALPN;
    use tokio::process::Command;

    use crate::net::p2p_connector::IrohConnector;

    const CHILD_ENV: &str = "FM_TEST_GUARDIAN_IP_TRANSPORT_CHILD";
    const TARGET_ENV: &str = "FM_TEST_GUARDIAN_IP_TRANSPORT_TARGET";

    // Isolate environment changes from other tests, and exercise both production
    // builders rather than a copy of their configuration logic.
    let Ok(expected_direct) = std::env::var(CHILD_ENV) else {
        // A local direct-only API peer also verifies the guardian's outbound
        // connector policy, including its existing direct-address overrides.
        let direct_peer = iroh_next::Endpoint::builder(iroh_next::endpoint::presets::Minimal)
            .clear_ip_transports()
            .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))?
            .alpns(vec![FEDIMINT_API_ALPN.to_vec()])
            .bind()
            .await?;
        let listener = direct_peer.clone();
        let accept_task = tokio::spawn(async move {
            while let Some(incoming) = listener.accept().await {
                let connection = incoming.await.expect("local test peer connects");
                tokio::spawn(async move { connection.closed().await });
            }
        });
        for (value, expected_direct) in [
            (None, true),
            (Some("true"), true),
            (Some("1"), true),
            (Some("false"), false),
            (Some("0"), false),
        ] {
            let mut child = Command::new(std::env::current_exe()?);
            child
                .args([
                    "--exact",
                    "net::iroh::tests::guardian_ip_transport_option",
                    "--nocapture",
                ])
                .env(CHILD_ENV, expected_direct.to_string())
                .env(FM_IROH_N0_DISCOVERY_ENABLE_ENV, "false")
                .env(FM_IROH_DHT_ENABLE_ENV, "false")
                .env(FM_IROH_RELAYS_ENABLE_ENV, "true")
                .env(TARGET_ENV, direct_peer.id().to_string())
                .env(
                    FM_IROH_CONNECT_OVERRIDES_PLAIN_ENV,
                    format!("{}={}", direct_peer.id(), direct_peer.bound_sockets()[0]),
                );
            if let Some(value) = value {
                child.env(FM_IROH_P2P_ENABLE_ENV, value);
            } else {
                child.env_remove(FM_IROH_P2P_ENABLE_ENV);
            }
            let output = child.output().await?;
            assert!(
                output.status.success() && ran_one_test(&output.stdout),
                "{value:?}: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        }
        direct_peer.close().await;
        accept_task.await?;
        return Ok(());
    };
    let expected_direct: bool = expected_direct.parse()?;
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let p2p_secret = iroh::SecretKey::from_bytes(&[42; 32]);
    let node_ids = BTreeMap::from([(fedimint_core::PeerId::from(0), p2p_secret.public())]);
    let p2p =
        IrohConnector::new_no_overrides(p2p_secret, bind_addr, None, Vec::new(), node_ids).await?;
    let api = build_iroh_v1_endpoint(
        iroh_next::SecretKey::from_bytes(&[43; 32]),
        bind_addr,
        IpFamilies::Both,
        None,
        Vec::new(),
        b"test-api",
    )
    .await?;

    for endpoint in [&p2p.endpoint, &api] {
        let sockets = endpoint.bound_sockets();
        if expected_direct {
            // The API endpoint may add an IPv6 socket for the other family.
            let ipv4: Vec<_> = sockets.iter().filter(|s| s.is_ipv4()).collect();
            assert_eq!(ipv4.len(), 1);
            assert_eq!(ipv4[0].ip(), bind_addr.ip());
            assert_ne!(ipv4[0].port(), 0);
        } else {
            assert!(sockets.is_empty(), "relay-only must not bind IP sockets");
            assert!(
                endpoint.addr().ip_addrs().next().is_none(),
                "relay-only must not advertise IP addresses"
            );
        }
        endpoint.close().await;
    }
    let connectors = guardian_connector_registry_builder().bind().await;
    let url = iroh_next_endpoint_url(&std::env::var(TARGET_ENV)?)?;
    let connection = tokio::time::timeout(
        Duration::from_secs(2),
        connectors.connect_guardian(&url, None),
    )
    .await;
    assert_eq!(
        matches!(connection, Ok(Ok(_))),
        expected_direct,
        "only direct-enabled guardian connectors may reach a direct-only peer"
    );
    Ok(())
}

/// A guardian without relays has to publish its direct addresses for the API
/// identity, or clients that only know its endpoint id cannot find it.
#[tokio::test]
async fn api_endpoint_is_discoverable_without_relays() -> anyhow::Result<()> {
    use std::net::SocketAddr;
    use std::time::Duration;

    use fedimint_core::envs::{
        FM_IROH_DHT_ENABLE_ENV, FM_IROH_N0_DISCOVERY_ENABLE_ENV,
        FM_IROH_PKARR_PUBLISHER_ENABLE_ENV, FM_IROH_RELAYS_ENABLE_ENV,
    };
    use fedimint_core::util::SafeUrl;
    use iroh_next::address_lookup::DnsAddressLookup;
    use iroh_next::endpoint::presets::Minimal;
    use iroh_next::test_utils::DnsPkarrServer;
    use iroh_next::{Endpoint, RelayMode};
    use tokio::process::Command;

    const CHILD_ENV: &str = "FM_TEST_API_DISCOVERY_CHILD";
    const ALPN: &[u8] = b"test-api";

    // The relay and discovery policy is read from the environment, so we run
    // the test in a child process to isolate it from other tests.
    if std::env::var(CHILD_ENV).is_err() {
        let output = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "net::iroh::tests::api_endpoint_is_discoverable_without_relays",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .env(FM_IROH_RELAYS_ENABLE_ENV, "false")
            .env(FM_IROH_N0_DISCOVERY_ENABLE_ENV, "false")
            .env(FM_IROH_DHT_ENABLE_ENV, "false")
            // CI disables the publisher for all other tests
            .env(FM_IROH_PKARR_PUBLISHER_ENABLE_ENV, "true")
            .output()
            .await?;

        assert!(
            output.status.success() && ran_one_test(&output.stdout),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );

        return Ok(());
    }

    let dns_pkarr = DnsPkarrServer::run().await?;

    let api = build_iroh_v1_endpoint(
        iroh_next::SecretKey::from_bytes(&[44; 32]),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        IpFamilies::BindAddr,
        Some(SafeUrl::parse(dns_pkarr.pkarr_url().as_str())?),
        Vec::new(),
        ALPN,
    )
    .await?;

    dns_pkarr
        .on_endpoint(&api.id(), Duration::from_secs(10))
        .await?;

    let listener = api.clone();

    let accept_task = fedimint_core::runtime::spawn("accept test client", async move {
        if let Some(incoming) = listener.accept().await {
            let connection = incoming.await.expect("client connects");

            connection.closed().await;
        }
    });

    // The client only knows the endpoint id and has to resolve its addresses
    // through the DNS server serving what was published to the Pkarr server,
    // without a relay to fall back to.
    let client = Endpoint::builder(Minimal)
        .relay_mode(RelayMode::Disabled)
        .address_lookup(DnsAddressLookup::builder("dns.iroh.test".to_owned()))
        .dns_resolver(dns_pkarr.dns_resolver())
        .bind()
        .await?;

    let connection =
        tokio::time::timeout(Duration::from_secs(10), client.connect(api.id(), ALPN)).await??;

    connection.close(0u32.into(), b"done");

    client.close().await;
    api.close().await;
    accept_task.await?;

    Ok(())
}

/// Like the Iroh 0.35 endpoint it replaces, the configured API identity bound
/// to an IPv4 address is also reachable over IPv6 without a relay.
#[tokio::test]
async fn dual_stack_api_endpoint_is_reachable_over_ipv6() -> anyhow::Result<()> {
    use std::net::{Ipv6Addr, SocketAddr};
    use std::time::Duration;

    use iroh_next::endpoint::presets::Minimal;
    use iroh_next::{Endpoint, EndpointAddr, RelayMode};

    const ALPN: &[u8] = b"test-api";

    if std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_err() {
        // The host has no IPv6, so there is no route to preserve.
        return Ok(());
    }

    let api = build_iroh_v1_endpoint(
        iroh_next::SecretKey::from_bytes(&[45; 32]),
        SocketAddr::from(([0, 0, 0, 0], 0)),
        IpFamilies::Both,
        None,
        Vec::new(),
        ALPN,
    )
    .await?;

    let ipv6_port = api
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv6)
        .expect("dual-stack endpoint binds an IPv6 socket")
        .port();

    let listener = api.clone();

    let accept_task = fedimint_core::runtime::spawn("accept test client", async move {
        if let Some(incoming) = listener.accept().await {
            let connection = incoming.await.expect("client connects");

            connection.closed().await;
        }
    });

    let client = Endpoint::builder(Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr((Ipv6Addr::LOCALHOST, 0))?
        .bind()
        .await?;

    let addr = EndpointAddr::new(api.id())
        .with_ip_addr(SocketAddr::from((Ipv6Addr::LOCALHOST, ipv6_port)));

    let connection =
        tokio::time::timeout(Duration::from_secs(10), client.connect(addr, ALPN)).await??;

    connection.close(0u32.into(), b"done");

    client.close().await;
    api.close().await;
    accept_task.await?;

    Ok(())
}

/// Find a port that is free for both IPv6 and, on the next port, IPv4.
fn free_port_pair() -> u16 {
    use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};

    (0..100)
        .find_map(|_| {
            let port = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
                .ok()?
                .local_addr()
                .ok()?
                .port();
            let next = port.checked_add(1)?;
            UdpSocket::bind((Ipv4Addr::UNSPECIFIED, next)).ok()?;
            Some(port)
        })
        .expect("found a free port pair")
}

/// With an IPv6 API bind and the transitional listener on the next IPv4
/// port, the optional IPv4 socket of the default listener must not take the
/// port the transitional listener requires.
#[tokio::test]
async fn both_api_listeners_start_with_an_ipv6_api_bind() -> anyhow::Result<()> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    if std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_err() {
        // The host has no IPv6, so the configuration cannot occur.
        return Ok(());
    }

    let port = free_port_pair();

    let settings = IrohApiListenersSettings {
        default: IrohApiListenerSettings {
            secret_key: iroh_next::SecretKey::from_bytes(&[46; 32]),
            bind: SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
        },
        transitional: IrohApiListenerSettings {
            secret_key: iroh_next::SecretKey::from_bytes(&[47; 32]),
            bind: SocketAddr::from((Ipv4Addr::UNSPECIFIED, port + 1)),
        },
    };

    let endpoints = bind_iroh_api_endpoints(settings, None, Vec::new()).await?;

    assert!(
        endpoints
            .transitional
            .bound_sockets()
            .contains(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port + 1)))
    );

    endpoints.default.close().await;
    endpoints.transitional.close().await;

    Ok(())
}

/// As in Iroh 0.35, the IPv6 socket of an IPv4-bound API endpoint moves to a
/// random port when the port after the IPv4 one is taken.
#[tokio::test]
async fn dual_stack_api_endpoint_falls_back_when_the_next_port_is_taken() -> anyhow::Result<()> {
    use std::io::ErrorKind;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

    use anyhow::Context as _;

    const MAX_ATTEMPTS: usize = 100;

    if UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_err() {
        // The host has no IPv6, so there is no route to preserve.
        return Ok(());
    }

    // Keep the primary port reserved while claiming the adjacent IPv6 port.
    // Another socket may already occupy that port, so try a new pair if needed.
    let mut attempts = 0..MAX_ATTEMPTS;
    let (primary, primary_addr, occupied, next_addr) = loop {
        anyhow::ensure!(
            attempts.next().is_some(),
            "could not reserve an adjacent IPv4/IPv6 UDP port pair in {MAX_ATTEMPTS} attempts"
        );
        let primary = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .context("reserve the primary IPv4 socket")?;
        let primary_addr = primary
            .local_addr()
            .context("get the primary IPv4 address")?;
        let Some(next_port) = primary_addr.port().checked_add(1) else {
            continue;
        };
        let next_addr = SocketAddr::from((Ipv6Addr::UNSPECIFIED, next_port));
        match UdpSocket::bind(next_addr) {
            Ok(occupied) => break (primary, primary_addr, occupied, next_addr),
            Err(error) if error.kind() == ErrorKind::AddrInUse => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("reserve the adjacent UDP socket at {next_addr}"));
            }
        }
    };

    // Release only the primary socket for Iroh to bind; keep its neighbor occupied.
    drop(primary);
    let api = build_iroh_v1_endpoint(
        iroh_next::SecretKey::from_bytes(&[48; 32]),
        primary_addr,
        IpFamilies::Both,
        None,
        Vec::new(),
        b"test-api",
    )
    .await
    .with_context(|| {
        format!("bind the API endpoint at {primary_addr} with {next_addr} occupied")
    })?;

    let ipv6 = api
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv6)
        .expect("the IPv6 socket falls back to a random port");
    assert_ne!(
        ipv6.port(),
        next_addr.port(),
        "the IPv6 socket must not use the occupied port {next_addr}"
    );

    drop(occupied);
    api.close().await;

    Ok(())
}

/// An IPv4 socket on the port after the IPv4 primary does not stop the IPv6
/// socket from using it, since Iroh binds IPv6 only.
#[tokio::test]
async fn dual_stack_api_endpoint_keeps_the_next_ipv6_port_next_to_an_ipv4_occupant()
-> anyhow::Result<()> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

    if UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_err() {
        // The host has no IPv6, so there is no route to preserve.
        return Ok(());
    }

    // Find an IPv4 port whose next port is free on IPv6 and hold the next
    // port on IPv4 only.
    let (ipv4_port, occupant) = (0..100)
        .find_map(|_| {
            let port = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
                .ok()?
                .local_addr()
                .ok()?
                .port();
            let next = port.checked_add(1)?;
            let occupant = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, next)).ok()?;
            super::ipv6_udp_port_is_free(SocketAddr::from((Ipv6Addr::UNSPECIFIED, next)))
                .then_some((port, occupant))
        })
        .expect("found a free port pair");

    let api = build_iroh_v1_endpoint(
        iroh_next::SecretKey::from_bytes(&[49; 32]),
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, ipv4_port)),
        IpFamilies::Both,
        None,
        Vec::new(),
        b"test-api",
    )
    .await?;

    let ipv6 = api
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv6)
        .expect("dual-stack endpoint binds an IPv6 socket");
    assert_eq!(ipv6.port(), ipv4_port + 1);

    drop(occupant);
    api.close().await;

    Ok(())
}
