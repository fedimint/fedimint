use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use bitcoin::secp256k1::{SECP256K1, SecretKey};
use fedimint_connectors::ConnectorRegistry;
use fedimint_core::Amount;
use fedimint_core::config::FederationId;
use fedimint_core::encoding::Decodable as _;
use fedimint_core::module::registry::ModuleRegistry;
use fedimint_core::util::SafeUrl;
use fedimint_lnv2_common::GatewayApi;
use fedimint_lnv2_common::endpoint_constants::{
    CREATE_BOLT11_INVOICE_ENDPOINT, ROUTING_INFO_ENDPOINT,
};
use fedimint_lnv2_common::gateway_api::{PaymentFee, RealGatewayConnection, RoutingInfo};
use tokio::net::TcpListener;
use tpe::AggregatePublicKey;

use super::{MIN_SENDABLE_MSAT, create_contract_and_fetch_invoice};

/// Compressed generator of the BLS12-381 G1 group
const G1_GENERATOR: &str = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";

#[tokio::test]
async fn payer_does_not_see_the_gateway_error() {
    let public_key = SecretKey::from_slice(&[1; 32])
        .expect("valid key")
        .public_key(SECP256K1);
    let fee = PaymentFee {
        base: Amount::ZERO,
        parts_per_million: 0,
    };
    let routing_info = RoutingInfo {
        lightning_public_key: public_key,
        lightning_alias: None,
        module_public_key: public_key,
        send_fee_minimum: fee,
        send_fee_default: fee,
        expiration_delta_minimum: 0,
        expiration_delta_default: 0,
        receive_fee: fee,
        receive_enabled: true,
    };
    let gateway = Router::new()
        .route(
            ROUTING_INFO_ENDPOINT,
            post(move || async move { Json(routing_info) }),
        )
        .route(
            CREATE_BOLT11_INVOICE_ENDPOINT,
            post(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "gateway detail") }),
        );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test listener binds");
    let address = listener.local_addr().expect("listener has address");
    fedimint_core::runtime::spawn("failing gateway", async move {
        axum::serve(listener, gateway).await.expect("gateway runs");
    });

    let connectors = ConnectorRegistry::build_from_testing_defaults()
        .bind()
        .await;
    let error = create_contract_and_fetch_invoice(
        FederationId::dummy(),
        public_key,
        AggregatePublicKey::consensus_decode_hex(G1_GENERATOR, &ModuleRegistry::default())
            .expect("valid point"),
        vec![SafeUrl::parse(&format!("http://{address}/")).expect("test URL is safe")],
        MIN_SENDABLE_MSAT,
        3600,
        &RealGatewayConnection {
            api: GatewayApi::new(None, connectors),
        },
    )
    .await
    .expect_err("the gateway refuses to create an invoice");

    assert_eq!(error.to_string(), "Gateway failed to create an invoice");
}
