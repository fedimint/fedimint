use std::sync::Arc;
use std::time::Duration;

use fedimint_core::{apply, async_trait_maybe_send};
use tokio::sync::watch;

use crate::error::ServerError;
use crate::{ConnectionPool, ConnectorRegistry, IConnection};

#[derive(Debug)]
struct TestConnection {
    connected: watch::Sender<bool>,
}

#[apply(async_trait_maybe_send!)]
impl IConnection for TestConnection {
    async fn await_disconnection(&self) {
        self.connected
            .subscribe()
            .wait_for(|connected| !connected)
            .await
            .expect("test sender remains alive");
    }

    fn is_connected(&self) -> bool {
        *self.connected.borrow()
    }
}

#[tokio::test]
async fn http_gateway_connection_is_cached_but_does_not_outlive_the_pool() {
    use fedimint_core::runtime::timeout;

    for url in ["http://gateway.example/", "https://gateway.example/"] {
        let registry = ConnectorRegistry::build_from_client_defaults().bind().await;
        let pool = ConnectionPool::new(registry);
        let url = url.parse().unwrap();
        // Creating the real HTTP wrapper needs no server until the first request.
        let create = |url, _, registry: ConnectorRegistry| async move {
            Ok(registry.connect_gateway(&url).await.unwrap())
        };
        let first = pool
            .get_or_create_connection(&url, None, create)
            .await
            .unwrap();
        let other = pool.clone();
        let active = pool.get_active_connection_receiver();
        assert!(active.borrow().contains(&url));
        assert!(first.is_connected());
        let weak = Arc::downgrade(&first);
        drop(first);

        drop(pool);
        let cached = other
            .get_or_create_connection(&url, None, create)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&cached, &weak.upgrade().unwrap()));
        drop(cached);
        drop(other);
        assert!(active.has_changed().is_err(), "pool sender still alive");
        // The spawned task may still have to run to release its connection.
        timeout(Duration::from_secs(1), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("disconnect watcher retained the gateway connection");
    }
}

#[tokio::test(start_paused = true)]
async fn cancelled_probes_reconnect_after_server_returns() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use fedimint_core::runtime::{Instant, sleep, timeout};

    let registry = ConnectorRegistry::build_from_server_defaults().bind().await;
    let pool = ConnectionPool::<TestConnection>::new(registry);
    let url = "ws://guardian.example/".parse().unwrap();
    let available = Arc::new(AtomicBool::new(true));
    let attempts = Arc::new(AtomicUsize::new(0));
    let create = {
        let available = available.clone();
        let attempts = attempts.clone();
        move |_, _, _| {
            let available = available.clone();
            let attempts = attempts.clone();
            async move {
                attempts.fetch_add(1, Ordering::Relaxed);
                if !available.load(Ordering::Relaxed) {
                    return Err(ServerError::Connection(
                        std::io::Error::other("server offline").into(),
                    ));
                }
                Ok(Arc::new(TestConnection {
                    connected: watch::channel(true).0,
                }))
            }
        }
    };
    let first = pool
        .get_or_create_connection(&url, None, create.clone())
        .await
        .unwrap();
    available.store(false, Ordering::Relaxed);
    let mut active = pool.get_active_connection_receiver();
    assert!(active.borrow().contains(&url));
    first.connected.send_replace(false);
    // The watcher must remove the disconnected peer without a new request.
    timeout(
        Duration::from_secs(1),
        active.wait_for(|urls| urls.is_empty()),
    )
    .await
    .expect("no disconnect notification")
    .expect("the pool is still alive");

    let probe_limit = Duration::from_secs(1);
    let interval = Duration::from_secs(5);
    let mut cancellations = 0;
    // Let the real backoff grow beyond the probe's deadline.
    for _ in 0..20 {
        let result = timeout(
            probe_limit,
            pool.get_or_create_connection(&url, None, create.clone()),
        )
        .await;
        assert!(!matches!(result, Ok(Ok(_))));
        cancellations += usize::from(result.is_err());
        sleep(interval).await;
    }
    assert!(cancellations > 1);
    let before = attempts.load(Ordering::Relaxed);
    assert!(
        before > 1,
        "the outage must include failed connection attempts"
    );
    available.store(true, Ordering::Relaxed);

    // Allow recovery across later probes while keeping each probe bounded.
    for _ in 0..8 {
        let started = Instant::now();
        let result = timeout(
            probe_limit,
            pool.get_or_create_connection(&url, None, create.clone()),
        )
        .await;
        assert!(started.elapsed() <= probe_limit);
        if let Ok(Ok(connection)) = result {
            assert!(attempts.load(Ordering::Relaxed) > before);
            assert!(!Arc::ptr_eq(&first, &connection));
            connection.connected.send_replace(false);
            return;
        }
        sleep(interval).await;
    }
    panic!("bounded probes never reconnected after the server returned");
}
