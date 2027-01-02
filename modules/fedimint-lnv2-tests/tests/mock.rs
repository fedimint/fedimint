use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{SECP256K1, SecretKey};
use fedimint_api_client::api::ServerError;
use fedimint_core::config::FederationId;
use fedimint_core::secp256k1::Keypair;
use fedimint_core::secp256k1::rand::rngs::OsRng;
use fedimint_core::secp256k1::schnorr::Signature;
use fedimint_core::util::SafeUrl;
use fedimint_core::{Amount, OutPoint, apply, async_trait_maybe_send};
use fedimint_ln_common::bitcoin;
use fedimint_lnv2_common::contracts::{IncomingContract, OutgoingContract, PaymentImage};
use fedimint_lnv2_common::gateway_api::{GatewayConnection, PaymentFee, RoutingInfo};
use fedimint_lnv2_common::{Bolt11InvoiceDescription, LightningInvoice};
use lightning_invoice::{
    Bolt11Invoice, Currency, DEFAULT_EXPIRY_TIME, InvoiceBuilder, PaymentSecret,
};

const GATEWAY_SECRET: [u8; 32] = [1; 32];

const PAYABLE_PAYMENT_SECRET: [u8; 32] = [211; 32];

const UNPAYABLE_PAYMENT_SECRET: [u8; 32] = [212; 32];

const GATEWAY_CRASH_PAYMENT_SECRET: [u8; 32] = [213; 32];

pub const MOCK_INVOICE_PREIMAGE: [u8; 32] = [1; 32];

pub fn gateway() -> SafeUrl {
    SafeUrl::parse("https://gateway.xyz").expect("Valid Url")
}

pub fn gateway_keypair() -> Keypair {
    SecretKey::from_slice(&GATEWAY_SECRET)
        .expect("32 bytes; within curve order")
        .keypair(SECP256K1)
}

pub fn payable_invoice() -> Bolt11Invoice {
    bolt_11_invoice(PAYABLE_PAYMENT_SECRET, Currency::Regtest)
}

pub fn unpayable_invoice() -> Bolt11Invoice {
    bolt_11_invoice(UNPAYABLE_PAYMENT_SECRET, Currency::Regtest)
}

pub fn crash_invoice() -> Bolt11Invoice {
    bolt_11_invoice(GATEWAY_CRASH_PAYMENT_SECRET, Currency::Regtest)
}

fn bolt_11_invoice(payment_secret: [u8; 32], currency: Currency) -> Bolt11Invoice {
    let sk = SecretKey::new(&mut OsRng);
    let payment_hash = sha256::Hash::hash(&MOCK_INVOICE_PREIMAGE);

    InvoiceBuilder::new(currency)
        .description(String::new())
        .payment_hash(payment_hash)
        .current_timestamp()
        .min_final_cltv_expiry_delta(0)
        .payment_secret(PaymentSecret(payment_secret))
        .amount_milli_satoshis(1_000_000)
        .expiry_time(Duration::from_secs(DEFAULT_EXPIRY_TIME))
        .build_signed(|m| SECP256K1.sign_ecdsa_recoverable(m, &sk))
        .expect("Invoice creation failed")
}

pub fn signet_bolt_11_invoice() -> Bolt11Invoice {
    bolt_11_invoice(PAYABLE_PAYMENT_SECRET, Currency::Signet)
}

/// Consumes one planned failure, if any are left.
fn take_failure(failures: &AtomicUsize) -> bool {
    failures
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
}

fn dropped_connection() -> ServerError {
    ServerError::Connection(anyhow::anyhow!("connection dropped").into())
}

#[derive(Debug, Clone)]
pub struct MockGatewayConnection {
    keypair: Keypair,
    receive_enabled: bool,
    /// The capacity the mock gateway reports in its routing info.
    max_receivable: Option<Amount>,
    max_sendable: Option<Amount>,
    /// Requests that fail before the mock answers, counted down per endpoint.
    routing_info_failures: Arc<AtomicUsize>,
    bolt11_invoice_failures: Arc<AtomicUsize>,
    /// The payment hash of every invoice request, failed ones included.
    invoice_payment_hashes: Arc<Mutex<Vec<sha256::Hash>>>,
}

impl MockGatewayConnection {
    /// A gateway whose first `routing_info` and first `bolt11_invoice`
    /// requests fail as if the connection dropped.
    pub fn failing_first_requests() -> Self {
        MockGatewayConnection {
            routing_info_failures: Arc::new(AtomicUsize::new(1)),
            bolt11_invoice_failures: Arc::new(AtomicUsize::new(1)),
            ..Self::default()
        }
    }

    pub fn invoice_payment_hashes(&self) -> Vec<sha256::Hash> {
        self.invoice_payment_hashes
            .lock()
            .expect("lock poisoned")
            .clone()
    }

    /// A gateway that reports it can route no more than the given amounts.
    pub fn with_capacity(max_receivable: Amount, max_sendable: Amount) -> Self {
        MockGatewayConnection {
            max_receivable: Some(max_receivable),
            max_sendable: Some(max_sendable),
            ..Self::default()
        }
    }

    /// A gateway that has turned off receives for the federation.
    pub fn with_receive_disabled() -> Self {
        MockGatewayConnection {
            receive_enabled: false,
            ..Self::default()
        }
    }
}

impl Default for MockGatewayConnection {
    fn default() -> Self {
        MockGatewayConnection {
            keypair: gateway_keypair(),
            receive_enabled: true,
            max_receivable: None,
            max_sendable: None,
            routing_info_failures: Arc::new(AtomicUsize::new(0)),
            bolt11_invoice_failures: Arc::new(AtomicUsize::new(0)),
            invoice_payment_hashes: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[apply(async_trait_maybe_send!)]
impl GatewayConnection for MockGatewayConnection {
    async fn routing_info(
        &self,
        _gateway_api: SafeUrl,
        _federation_id: &FederationId,
    ) -> Result<Option<RoutingInfo>, ServerError> {
        if take_failure(&self.routing_info_failures) {
            return Err(dropped_connection());
        }

        Ok(Some(RoutingInfo {
            lightning_public_key: self.keypair.public_key(),
            lightning_alias: Some("mock-gateway".to_string()),
            module_public_key: self.keypair.public_key(),
            send_fee_default: PaymentFee::TRANSACTION_FEE_DEFAULT,
            send_fee_minimum: PaymentFee::TRANSACTION_FEE_DEFAULT,
            expiration_delta_default: 500,
            expiration_delta_minimum: 144,
            receive_fee: PaymentFee::TRANSACTION_FEE_DEFAULT,
            receive_enabled: self.receive_enabled,
            max_receivable: self.max_receivable,
            max_sendable: self.max_sendable,
        }))
    }

    async fn bolt11_invoice(
        &self,
        _gateway_api: SafeUrl,
        _federation_id: FederationId,
        contract: IncomingContract,
        invoice_amount: Amount,
        _description: Bolt11InvoiceDescription,
        expiry_time: u32,
    ) -> Result<Bolt11Invoice, ServerError> {
        let payment_hash = match contract.commitment.payment_image {
            PaymentImage::Hash(payment_hash) => payment_hash,
            PaymentImage::Point(..) => panic!("PaymentImage is not a payment hash"),
        };

        self.invoice_payment_hashes
            .lock()
            .expect("lock poisoned")
            .push(payment_hash);

        if take_failure(&self.bolt11_invoice_failures) {
            return Err(dropped_connection());
        }

        Ok(InvoiceBuilder::new(Currency::Regtest)
            .description(String::new())
            .payment_hash(payment_hash)
            .current_timestamp()
            .min_final_cltv_expiry_delta(0)
            .payment_secret(PaymentSecret([0; 32]))
            .amount_milli_satoshis(invoice_amount.msats)
            .expiry_time(Duration::from_secs(expiry_time as u64))
            .build_signed(|m| SECP256K1.sign_ecdsa_recoverable(m, &self.keypair.secret_key()))
            .unwrap())
    }

    async fn send_payment(
        &self,
        _gateway_api: SafeUrl,
        _federation_id: FederationId,
        _outpoint: OutPoint,
        contract: OutgoingContract,
        invoice: LightningInvoice,
        _auth: Signature,
    ) -> Result<Result<[u8; 32], Signature>, ServerError> {
        match invoice {
            LightningInvoice::Bolt11(invoice) => {
                if *invoice.payment_secret() == PaymentSecret(GATEWAY_CRASH_PAYMENT_SECRET) {
                    return Err(ServerError::InvalidRequest(
                        "Gateway crash payment secret".to_string(),
                    ));
                }

                if *invoice.payment_secret() == PaymentSecret(UNPAYABLE_PAYMENT_SECRET) {
                    return Ok(Err(self.keypair.sign_schnorr(contract.forfeit_message())));
                }

                Ok(Ok(MOCK_INVOICE_PREIMAGE))
            }
        }
    }
}
