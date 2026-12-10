use tokio::sync::OnceCell;
#[cfg(not(target_family = "wasm"))]
use tokio_rustls::rustls::crypto::CryptoProvider;

static INSTALL_CRYPTO: OnceCell<()> = OnceCell::const_new();

#[cfg(not(target_family = "wasm"))]
pub async fn install_crypto_provider() {
    use fedimint_logging::LOG_CORE;
    use tracing::warn;

    INSTALL_CRYPTO
        .get_or_init(|| async {
            if crypto_provider().install_default().is_err() {
                warn!(
                    target: LOG_CORE,
                    "Failed to install rustls crypto provider. Hopefully harmless."
                );
            }
        })
        .await;
}

/// The rustls provider for native TLS and QUIC (iroh) connections.
///
/// It is aws-lc-rs with the hybrid post-quantum key exchange `X25519MLKEM768`
/// first, so traffic recorded today cannot be decrypted later with a quantum
/// computer. Peers without ML-KEM negotiate `X25519` from the same
/// `ClientHello`. The list is explicit because rustls only puts the hybrid
/// first when some crate in the build enables its `prefer-post-quantum`
/// feature.
#[cfg(not(target_family = "wasm"))]
pub fn crypto_provider() -> CryptoProvider {
    use tokio_rustls::rustls::crypto::aws_lc_rs::{self, kx_group};

    CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    }
}
