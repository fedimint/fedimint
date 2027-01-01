use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::process::Output;
use std::str::FromStr;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, anyhow, ensure};
use bitcoin::Address;
use bitcoin::hashes::sha256;
use chrono::{DateTime, Utc};
use esplora_client::Txid;
use fedimint_core::config::FederationId;
use fedimint_core::envs::is_env_var_set;
use fedimint_core::runtime::{sleep, timeout};
use fedimint_core::secp256k1::PublicKey;
use fedimint_core::util::{backoff_util, retry};
use fedimint_core::{Amount, BitcoinAmountOrAll, BitcoinHash};
use fedimint_gateway_common::envs::FM_GATEWAY_IROH_SECRET_KEY_OVERRIDE_ENV;
use fedimint_gateway_common::{
    ChannelInfo, CreateOfferResponse, GatewayBalances, GatewayFedConfig, GetInvoiceResponse,
    ListTransactionsResponse, MnemonicResponse, PaymentDetails, PaymentStatus,
    PaymentSummaryResponse, V1_API_ENDPOINT, WithdrawResponse,
};
use fedimint_ln_server::common::lightning_invoice::Bolt11Invoice;
use fedimint_lnv2_common::gateway_api::PaymentFee;
use fedimint_logging::LOG_DEVIMINT;
use fedimint_testing_core::node_type::LightningNodeType;
use semver::Version;
use serde_json::Value;
use tokio::net::TcpStream;
use tracing::info;

use crate::envs::{
    FM_GATEWAY_API_ADDR_ENV, FM_GATEWAY_DATA_DIR_ENV, FM_GATEWAY_IROH_LISTEN_ADDR_ENV,
    FM_GATEWAY_LISTEN_ADDR_ENV, FM_GATEWAY_METRICS_LISTEN_ADDR_ENV, FM_PORT_LDK_ENV,
    FM_PRE_DKG_ENV,
};
use crate::external::{Bitcoind, LightningNode};
use crate::federation::Federation;
use crate::util::{
    Command, ProcessHandle, ProcessManager, get_gatewayv2_cli_path, poll, poll_with_timeout,
};
use crate::vars::utf8;
use crate::version_constants::{VERSION_0_10_0_ALPHA, VERSION_0_11_0_ALPHA};
use crate::{cmd, gatewaydv2};

#[cfg(test)]
mod tests;

fn parse_lightning_pubkey(info: &Value) -> Result<Option<PublicKey>> {
    // Inspect the response rather than inferring its shape from the CLI binary:
    // mixed-version tests can use a CLI and a gateway from different releases.
    let (key, field) = match info.get("lightning_info") {
        Some(state) if state.as_str() == Some("not_connected") => return Ok(None),
        Some(state) => (
            state
                .get("connected")
                .and_then(|info| info.get("public_key")),
            "lightning_info.connected.public_key",
        ),
        None => match info.get("lightning_pub_key") {
            Some(Value::Null) => return Ok(None),
            key => (key, "lightning_pub_key"),
        },
    };
    let key = key
        .and_then(Value::as_str)
        .with_context(|| format!("Gateway info must contain a string at {field}"))?;
    let key = key
        .parse()
        .map_err(|_| anyhow!("Gateway info contains an invalid public key at {field}"))?;
    Ok(Some(key))
}

async fn is_transient_gateway_info_failure(
    output: &Output,
    http_socket: Option<SocketAddr>,
    recheck_http_once: &mut bool,
) -> bool {
    fn is_http_send_error(message: &str) -> bool {
        message
            .strip_prefix("Unspecified server error: ")
            .unwrap_or(message)
            .starts_with("error sending request for url (")
    }

    let status = output.status.code();
    let response = serde_json::from_slice::<Value>(&output.stdout);
    let (send_error, diagnostic) = if let Ok(error) = &response {
        let code = error["code"].as_str();
        if matches!(
            (status, code),
            (Some(2), Some("connection_failed")) | (Some(6), Some("timeout"))
        ) {
            return true;
        }
        let diagnostic = error["error"].as_str().unwrap_or_default();
        (
            code == Some("internal") && is_http_send_error(diagnostic),
            diagnostic,
        )
    } else {
        // Legacy gateway-cli writes a human-readable report to stderr.
        let diagnostic = std::str::from_utf8(&output.stderr).unwrap_or_default();
        let send_error = output.stdout.is_empty()
            && diagnostic
                .lines()
                .filter_map(|line| line.strip_prefix("Error: "))
                .any(is_http_send_error);
        (send_error, diagnostic)
    };

    // HTTP connection refusal is not a structured transport error. Some CLI
    // releases include the refusal, others omit the underlying I/O cause.
    // Probe only the managed HTTP socket, and only for an HTTP send failure.
    let Some(socket) = http_socket.filter(|_| status == Some(1) && send_error) else {
        return false;
    };
    if diagnostic.contains("Connection refused (os error ") {
        return true;
    }
    match TcpStream::connect(socket).await {
        Err(error) => error.kind() == io::ErrorKind::ConnectionRefused,
        // The listener may have started since the CLI attempt. Recheck once
        // rather than treating a listening socket as proof of a permanent fault.
        Ok(_) => std::mem::take(recheck_http_once),
    }
}

async fn wait_for_lightning_pubkey<Fut>(
    readiness_timeout: Duration,
    http_socket: Option<SocketAddr>,
    get_info: impl Fn() -> Fut,
) -> Result<PublicKey>
where
    Fut: Future<Output = io::Result<Output>>,
{
    timeout(readiness_timeout, async {
        let mut recheck_http_once = true;
        loop {
            let output = get_info()
                .await
                .map_err(|_| anyhow!("Could not run gateway-cli info for Lightning readiness"))?;
            if output.status.success() {
                let info = serde_json::from_slice(&output.stdout).map_err(|_| {
                    anyhow!("Gateway CLI returned invalid JSON for Lightning readiness")
                })?;
                if let Some(key) = parse_lightning_pubkey(&info)? {
                    return Ok(key);
                }
            } else {
                anyhow::ensure!(
                    is_transient_gateway_info_failure(&output, http_socket, &mut recheck_http_once)
                        .await,
                    "gateway-cli info exited with {} during Lightning readiness",
                    output.status
                );
            }
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .map_err(|_| {
        anyhow!(
            "Timed out after {readiness_timeout:?} waiting for the gateway Lightning public key"
        )
    })?
}

#[derive(Debug, Clone)]
pub struct GatewayClient {
    http_address: String,
    http_port: u16,
    iroh_node_id: iroh_base::NodeId,
    password: Option<String>,
    use_iroh: bool,
    /// Data directory of the gateway daemon, used to locate the
    /// `gatewaydv2-cli` admin Unix socket for v2 gateways.
    data_dir: PathBuf,
    /// Whether this is a `gatewaydv2` (LDK + LNv2 only) gateway, which is
    /// driven through the picomint-style `gatewaydv2-cli` admin CLI over a
    /// Unix socket instead of the v1 HTTP `gateway-cli`.
    v2: bool,
}

impl<'a> GatewayClient {
    pub fn new(gw: &'a Gatewayd) -> Self {
        Self {
            http_address: gw.addr.clone(),
            http_port: gw.gw_port,
            iroh_node_id: gw.node_id,
            password: None,
            use_iroh: false,
            data_dir: gw.data_dir.clone(),
            v2: gw.v2,
        }
    }

    pub fn cmd(&self) -> Command {
        let password = match &self.password {
            Some(pass) => pass,
            None => "theresnosecondbest",
        };

        let address = self.address();

        cmd!(
            crate::util::get_gateway_cli_path(),
            "--rpcpassword",
            password,
            "-a",
            address
        )
    }

    pub fn with_password(mut self, password: &str) -> Self {
        self.password = Some(password.to_string());
        self
    }

    pub fn with_iroh(mut self) -> Self {
        self.use_iroh = true;
        self
    }

    pub fn address(&self) -> String {
        if self.use_iroh {
            format!("iroh://{}", self.iroh_node_id)
        } else {
            self.http_address.clone()
        }
    }

    pub async fn client_config(&self, fed_id: String) -> Result<GatewayFedConfig> {
        let client_config = cmd!(self, "cfg", "client-config", "--federation-id", fed_id)
            .out_json()
            .await?;
        Ok(serde_json::from_value(client_config)?)
    }

    pub async fn gateway_id(&self) -> Result<String> {
        let info = self.get_info().await?;
        let gateway_id = info["gateway_id"]
            .as_str()
            .context("gateway_id must be a string")?
            .to_owned();
        Ok(gateway_id)
    }

    pub async fn get_info(&self) -> Result<serde_json::Value> {
        retry(
            "Getting gateway info via gateway-cli info",
            backoff_util::aggressive_backoff(),
            || async { cmd!(self, "info").out_json().await },
        )
        .await
        .context("Getting gateway info via gateway-cli info")
    }

    pub async fn lightning_pubkey(&self) -> Result<PublicKey> {
        if self.v2 {
            return Ok(gatewaydv2::info(&self.data_dir).await?.lightning_pk);
        }

        self.lightning_pubkey_with_timeout(Duration::from_secs(60))
            .await
    }

    pub(crate) async fn lightning_pubkey_with_timeout(
        &self,
        readiness_timeout: Duration,
    ) -> Result<PublicKey> {
        let http_socket = (!self.use_iroh).then(|| (Ipv4Addr::LOCALHOST, self.http_port).into());
        wait_for_lightning_pubkey(readiness_timeout, http_socket, || async {
            // The readiness deadline covers each command as well as the sleeps.
            // `cmd!` kills the child on cancellation. Capture output directly
            // so readiness errors never include command arguments or output.
            cmd!(self, "info").cmd.output().await
        })
        .await
    }

    pub async fn connect_fed(&self, invite_code: String) -> Result<serde_json::Value> {
        let fed_info = poll("gateway connect-fed", || async {
            let value = if self.v2 {
                gatewaydv2::federation_join(&self.data_dir, &invite_code)
                    .await
                    .map_err(ControlFlow::Continue)?
            } else {
                cmd!(self, "connect-fed", invite_code.clone())
                    .out_json()
                    .await
                    .map_err(ControlFlow::Continue)?
            };
            Ok(value)
        })
        .await?;
        Ok(fed_info)
    }

    pub async fn recover_fed(&self, fed: &Federation) -> Result<()> {
        let federation_id = fed.calculate_federation_id();
        let invite_code = fed.invite_code()?;
        info!(target: LOG_DEVIMINT, federation_id = %federation_id, "Recovering...");
        poll("gateway connect-fed --recover=true", || async {
            cmd!(self, "connect-fed", invite_code.clone(), "--recover=true")
                .run()
                .await
                .map_err(ControlFlow::Continue)?;
            Ok(())
        })
        .await?;
        Ok(())
    }

    pub async fn backup_to_fed(&self, fed: &Federation) -> Result<()> {
        let federation_id = fed.calculate_federation_id();
        cmd!(self, "ecash", "backup", "--federation-id", federation_id)
            .run()
            .await?;
        Ok(())
    }

    pub async fn get_pegin_addr(&self, fed_id: &str) -> Result<String> {
        if self.v2 {
            return gatewaydv2::wallet_receive_address(&self.data_dir, fed_id).await;
        }

        let gateway_cli_version = crate::util::GatewayCli::version_or_default().await;
        if gateway_cli_version >= *VERSION_0_11_0_ALPHA {
            // New format: JSON object with "address" field
            let value = cmd!(self, "ecash", "pegin", "--federation-id={fed_id}")
                .out_json()
                .await?;
            Ok(value["address"]
                .as_str()
                .context("address must be a string")?
                .to_owned())
        } else {
            // Old format: raw address string
            Ok(cmd!(self, "ecash", "pegin", "--federation-id={fed_id}")
                .out_json()
                .await?
                .as_str()
                .context("address must be a string")?
                .to_owned())
        }
    }

    /// Query the gateway's payment log for `fed_id`, filtered to
    /// `event_kinds`, returning the newest `pagination_size` matching entries
    /// as raw JSON.
    pub async fn payment_log(
        &self,
        fed_id: &str,
        event_kinds: &[&str],
        pagination_size: usize,
    ) -> Result<serde_json::Value> {
        cmd!(
            self,
            "payment-log",
            "--federation-id={fed_id}",
            "--pagination-size={pagination_size}"
        )
        .args(event_kinds.iter().flat_map(|kind| ["--event-kinds", *kind]))
        .out_json()
        .await
    }

    pub async fn get_ln_onchain_address(&self) -> Result<String> {
        if self.v2 {
            return gatewaydv2::onchain_receive_address(&self.data_dir).await;
        }

        let gateway_cli_version = crate::util::GatewayCli::version_or_default().await;
        if gateway_cli_version >= *VERSION_0_11_0_ALPHA {
            // New format: JSON object with "address" field
            let value = cmd!(self, "onchain", "address").out_json().await?;
            Ok(value["address"]
                .as_str()
                .context("address must be a string")?
                .to_owned())
        } else {
            // Old format: raw address string
            cmd!(self, "onchain", "address").out_string().await
        }
    }

    pub async fn get_mnemonic(&self) -> Result<MnemonicResponse> {
        let value = retry(
            "Getting gateway mnemonic",
            backoff_util::aggressive_backoff(),
            || async { cmd!(self, "seed").out_json().await },
        )
        .await
        .context("Getting gateway mnemonic")?;

        Ok(serde_json::from_value(value)?)
    }

    pub async fn leave_federation(&self, federation_id: FederationId) -> Result<serde_json::Value> {
        let fed_info = cmd!(self, "leave-fed", "--federation-id", federation_id)
            .out_json()
            .await?;
        Ok(fed_info)
    }

    pub async fn create_invoice(&self, amount_msats: u64) -> Result<Bolt11Invoice> {
        ensure!(
            !self.v2,
            "gatewaydv2 has no command to issue an invoice of its node"
        );

        let gateway_cli_version = crate::util::GatewayCli::version_or_default().await;
        let invoice_str = if gateway_cli_version >= *VERSION_0_11_0_ALPHA {
            // New format: JSON object with "invoice" field
            let value = cmd!(self, "lightning", "create-invoice", amount_msats)
                .out_json()
                .await?;
            value["invoice"]
                .as_str()
                .context("invoice must be a string")?
                .to_owned()
        } else {
            // Old format: raw invoice string
            cmd!(self, "lightning", "create-invoice", amount_msats)
                .out_string()
                .await?
        };
        Ok(Bolt11Invoice::from_str(&invoice_str)?)
    }

    pub async fn pay_invoice(&self, invoice: Bolt11Invoice) -> Result<()> {
        ensure!(
            !self.v2,
            "gatewaydv2 has no command to pay an invoice from its node"
        );

        cmd!(self, "lightning", "pay-invoice", invoice.to_string())
            .run()
            .await?;

        Ok(())
    }

    pub async fn send_ecash(&self, federation_id: String, amount_msats: u64) -> Result<String> {
        let value = cmd!(
            self,
            "ecash",
            "send",
            "--federation-id",
            federation_id,
            amount_msats
        )
        .out_json()
        .await?;
        let ecash: String = serde_json::from_value(
            value
                .get("notes")
                .expect("notes key does not exist")
                .clone(),
        )?;
        Ok(ecash)
    }

    pub async fn receive_ecash(&self, ecash: String) -> Result<()> {
        cmd!(self, "ecash", "receive", "--notes", ecash)
            .run()
            .await?;
        Ok(())
    }

    pub async fn get_balances(&self) -> Result<GatewayBalances> {
        let value = cmd!(self, "get-balances").out_json().await?;
        Ok(serde_json::from_value(value)?)
    }

    pub async fn ecash_balance(&self, federation_id: String) -> anyhow::Result<u64> {
        if self.v2 {
            return gatewaydv2::federation_balance(&self.data_dir, &federation_id).await;
        }

        let federation_id = FederationId::from_str(&federation_id)?;
        let balances = self.get_balances().await?;
        let ecash_balance = balances
            .ecash_balances
            .into_iter()
            .find(|info| info.federation_id == federation_id)
            .ok_or(anyhow::anyhow!("Gateway is not joined to federation"))?
            .ecash_balance_msats
            .msats;
        Ok(ecash_balance)
    }

    pub async fn close_channel(&self, remote_pubkey: PublicKey, force: bool) -> Result<()> {
        let gateway_cli_version = crate::util::GatewayCli::version_or_default().await;
        let mut close_channel = if force {
            cmd!(
                self,
                "lightning",
                "close-channels-with-peer",
                "--pubkey",
                remote_pubkey,
                "--force",
            )
        } else if gateway_cli_version < *VERSION_0_10_0_ALPHA {
            cmd!(
                self,
                "lightning",
                "close-channels-with-peer",
                "--pubkey",
                remote_pubkey,
            )
        } else {
            cmd!(
                self,
                "lightning",
                "close-channels-with-peer",
                "--pubkey",
                remote_pubkey,
                "--sats-per-vbyte",
                "10",
            )
        };

        close_channel.run().await?;

        Ok(())
    }

    /// Send close requests for all channels without waiting for them to
    /// become inactive. See [`Self::close_all_channels`] for a version
    /// that polls until closure is confirmed.
    pub async fn close_all_channels_no_wait(&self, force: bool) -> Result<()> {
        let channels = self.list_channels().await?;

        for chan in channels {
            let remote_pubkey = chan.remote_pubkey;
            self.close_channel(remote_pubkey, force).await?;
        }

        Ok(())
    }

    /// Close all channels and poll until none are active.
    ///
    /// Only waits for channels that existed at the time of the call, so
    /// channels opened while polling are ignored.
    pub async fn close_all_channels(&self, force: bool, timeout: Duration) -> Result<()> {
        let channels = self.list_channels().await?;
        let closing_peers: HashSet<_> = channels.iter().map(|chan| chan.remote_pubkey).collect();

        for chan in channels {
            self.close_channel(chan.remote_pubkey, force).await?;
        }

        poll_with_timeout("waiting for channels to close", timeout, || async {
            let channels = self.list_channels().await.map_err(ControlFlow::Continue)?;
            if channels
                .iter()
                .any(|chan| closing_peers.contains(&chan.remote_pubkey) && chan.is_active)
            {
                return Err(ControlFlow::Continue(anyhow::anyhow!(
                    "Some channels are still active"
                )));
            }
            Ok(())
        })
        .await
    }

    /// Open a channel with the gateway's lightning node, returning the funding
    /// transaction txid.
    pub async fn open_channel(
        &self,
        gw: &Gatewayd,
        channel_size_sats: u64,
        push_amount_sats: Option<u64>,
    ) -> Result<Txid> {
        let pubkey = gw.client().lightning_pubkey().await?;

        if self.v2 {
            return gatewaydv2::channel_open(
                &self.data_dir,
                pubkey,
                &gw.lightning_node_addr,
                channel_size_sats,
                push_amount_sats.unwrap_or(0),
            )
            .await;
        }

        let gateway_cli_version = crate::util::GatewayCli::version_or_default().await;

        let txid_str = if gateway_cli_version >= *VERSION_0_11_0_ALPHA {
            // New format: JSON object with "funding_txid" field
            let value = cmd!(
                self,
                "lightning",
                "open-channel",
                "--pubkey",
                pubkey,
                "--host",
                gw.lightning_node_addr,
                "--channel-size-sats",
                channel_size_sats,
                "--push-amount-sats",
                push_amount_sats.unwrap_or(0)
            )
            .out_json()
            .await?;

            value["funding_txid"]
                .as_str()
                .context("funding_txid must be a string")?
                .to_owned()
        } else {
            // Old format: raw txid string
            cmd!(
                self,
                "lightning",
                "open-channel",
                "--pubkey",
                pubkey,
                "--host",
                gw.lightning_node_addr,
                "--channel-size-sats",
                channel_size_sats,
                "--push-amount-sats",
                push_amount_sats.unwrap_or(0)
            )
            .out_string()
            .await?
        };

        Ok(Txid::from_str(&txid_str)?)
    }

    pub async fn set_channel_fees(
        &self,
        funding_outpoint: bitcoin::OutPoint,
        base_fee_msat: u64,
        parts_per_million: u64,
    ) -> Result<()> {
        cmd!(
            self,
            "lightning",
            "set-channel-fees",
            "--funding-outpoint",
            funding_outpoint,
            "--base-fee-msat",
            base_fee_msat,
            "--parts-per-million",
            parts_per_million,
        )
        .run()
        .await?;
        Ok(())
    }

    pub async fn list_channels(&self) -> Result<Vec<ChannelInfo>> {
        if self.v2 {
            return gatewaydv2::channel_list(&self.data_dir).await;
        }

        let channels = cmd!(self, "lightning", "list-channels").out_json().await?;

        let channels = channels
            .as_array()
            .context("channels must be an array")?
            .iter()
            .map(|channel| {
                let remote_pubkey = channel["remote_pubkey"]
                    .as_str()
                    .context("remote_pubkey must be a string")?
                    .to_owned();
                let channel_size_sats = channel["channel_size_sats"]
                    .as_u64()
                    .context("channel_size_sats must be a u64")?;
                let outbound_liquidity_sats = channel["outbound_liquidity_sats"]
                    .as_u64()
                    .context("outbound_liquidity_sats must be a u64")?;
                let inbound_liquidity_sats = channel["inbound_liquidity_sats"]
                    .as_u64()
                    .context("inbound_liquidity_sats must be a u64")?;
                let is_active = channel["is_active"].as_bool().unwrap_or(true);
                let funding_outpoint = channel.get("funding_outpoint").map(|v| {
                    serde_json::from_value::<bitcoin::OutPoint>(v.clone())
                        .expect("Could not deserialize outpoint")
                });
                let remote_node_alias = channel
                    .get("remote_node_alias")
                    .map(std::string::ToString::to_string);
                let remote_address = channel
                    .get("remote_address")
                    .map(std::string::ToString::to_string);
                let base_fee_msat = channel
                    .get("base_fee_msat")
                    .and_then(serde_json::Value::as_u64);
                let parts_per_million = channel
                    .get("parts_per_million")
                    .and_then(serde_json::Value::as_u64);
                Ok(ChannelInfo {
                    remote_pubkey: remote_pubkey
                        .parse()
                        .expect("Lightning node returned invalid remote channel pubkey"),
                    channel_size_sats,
                    outbound_liquidity_sats,
                    inbound_liquidity_sats,
                    is_active,
                    funding_outpoint,
                    remote_node_alias,
                    remote_address,
                    base_fee_msat,
                    parts_per_million,
                })
            })
            .collect::<Result<Vec<ChannelInfo>>>()?;
        Ok(channels)
    }

    pub async fn wait_for_block_height(&self, target_block_height: u64) -> Result<()> {
        if self.v2 {
            poll("waiting for block height", || async {
                let info = gatewaydv2::info(&self.data_dir)
                    .await
                    .map_err(ControlFlow::Continue)?;
                if info.block_height >= target_block_height && info.synced_to_chain {
                    return Ok(());
                }
                Err(ControlFlow::Continue(anyhow!("Not synced to block")))
            })
            .await?;
            return Ok(());
        }

        let gateway_cli_version = crate::util::GatewayCli::version_or_default().await;
        poll("waiting for block height", || async {
            let info = self.get_info().await.map_err(ControlFlow::Continue)?;

            let height_value = if gateway_cli_version < *VERSION_0_10_0_ALPHA {
                info["block_height"].clone()
            } else {
                info["lightning_info"]["connected"]["block_height"].clone()
            };

            let block_height: Option<u32> = serde_json::from_value(height_value)
                .context("Could not parse block height")
                .map_err(ControlFlow::Continue)?;
            let Some(block_height) = block_height else {
                return Err(ControlFlow::Continue(anyhow!("Not synced any blocks yet")));
            };

            let synced_value = if gateway_cli_version < *VERSION_0_10_0_ALPHA {
                info["synced_to_chain"].clone()
            } else {
                info["lightning_info"]["connected"]["synced_to_chain"].clone()
            };
            let synced = synced_value
                .as_bool()
                .expect("Could not get synced_to_chain");
            if block_height >= target_block_height as u32 && synced {
                return Ok(());
            }

            Err(ControlFlow::Continue(anyhow!("Not synced to block")))
        })
        .await?;
        Ok(())
    }

    pub async fn get_lightning_fee(&self, fed_id: String) -> Result<PaymentFee> {
        let info_value = self.get_info().await?;
        let federations = info_value["federations"]
            .as_array()
            .expect("federations is an array");

        let fed = federations
            .iter()
            .find(|fed| {
                serde_json::from_value::<String>(fed["federation_id"].clone())
                    .expect("could not deserialize federation_id")
                    == fed_id
            })
            .ok_or_else(|| anyhow!("Federation not found"))?;

        let lightning_fee = fed["config"]["lightning_fee"].clone();
        let base: Amount = serde_json::from_value(lightning_fee["base"].clone())
            .map_err(|e| anyhow!("Couldnt parse base: {e}"))?;
        let parts_per_million: u64 =
            serde_json::from_value(lightning_fee["parts_per_million"].clone())
                .map_err(|e| anyhow!("Couldnt parse parts_per_million: {e}"))?;

        Ok(PaymentFee {
            base,
            parts_per_million,
        })
    }

    pub async fn set_federation_routing_fee(
        &self,
        fed_id: String,
        base: u64,
        ppm: u64,
    ) -> Result<()> {
        cmd!(
            self,
            "cfg",
            "set-fees",
            "--federation-id",
            fed_id,
            "--ln-base",
            base,
            "--ln-ppm",
            ppm
        )
        .run()
        .await?;

        Ok(())
    }

    pub async fn set_federation_transaction_fee(
        &self,
        fed_id: String,
        base: u64,
        ppm: u64,
    ) -> Result<()> {
        cmd!(
            self,
            "cfg",
            "set-fees",
            "--federation-id",
            fed_id,
            "--tx-base",
            base,
            "--tx-ppm",
            ppm
        )
        .run()
        .await?;

        Ok(())
    }

    pub async fn payment_summary(&self) -> Result<PaymentSummaryResponse> {
        let out_json = cmd!(self, "payment-summary").out_json().await?;
        Ok(serde_json::from_value(out_json).expect("Could not deserialize PaymentSummaryResponse"))
    }

    pub async fn wait_bolt11_invoice(&self, payment_hash: Vec<u8>) -> Result<()> {
        let payment_hash =
            sha256::Hash::from_slice(&payment_hash).expect("Could not parse payment hash");
        let invoice_val = cmd!(
            self,
            "lightning",
            "get-invoice",
            "--payment-hash",
            payment_hash
        )
        .out_json()
        .await?;
        let invoice: GetInvoiceResponse =
            serde_json::from_value(invoice_val).expect("Could not parse GetInvoiceResponse");
        anyhow::ensure!(invoice.status == PaymentStatus::Succeeded);

        Ok(())
    }

    pub async fn list_transactions(
        &self,
        start: SystemTime,
        end: SystemTime,
    ) -> Result<Vec<PaymentDetails>> {
        let start_datetime: DateTime<Utc> = start.into();
        let end_datetime: DateTime<Utc> = end.into();
        let response = cmd!(
            self,
            "lightning",
            "list-transactions",
            "--start-time",
            start_datetime.to_rfc3339(),
            "--end-time",
            end_datetime.to_rfc3339()
        )
        .out_json()
        .await?;
        let transactions = serde_json::from_value::<ListTransactionsResponse>(response)?;
        Ok(transactions.transactions)
    }

    pub async fn create_offer(&self, amount: Option<Amount>) -> Result<String> {
        let offer_value = if let Some(amount) = amount {
            cmd!(
                self,
                "lightning",
                "create-offer",
                "--amount-msat",
                amount.msats
            )
            .out_json()
            .await?
        } else {
            cmd!(self, "lightning", "create-offer").out_json().await?
        };
        let offer_response = serde_json::from_value::<CreateOfferResponse>(offer_value)
            .expect("Could not parse offer response");
        Ok(offer_response.offer)
    }

    pub async fn pay_offer(&self, offer: String, amount: Option<Amount>) -> Result<()> {
        if let Some(amount) = amount {
            cmd!(
                self,
                "lightning",
                "pay-offer",
                "--offer",
                offer,
                "--amount-msat",
                amount.msats
            )
            .run()
            .await?;
        } else {
            cmd!(self, "lightning", "pay-offer", "--offer", offer)
                .run()
                .await?;
        }

        Ok(())
    }

    pub async fn send_onchain(
        &self,
        bitcoind: &Bitcoind,
        amount: BitcoinAmountOrAll,
        fee_rate: u64,
    ) -> Result<bitcoin::Txid> {
        let withdraw_address = bitcoind.get_new_address().await?;
        let value = cmd!(
            self,
            "onchain",
            "send",
            "--address",
            withdraw_address,
            "--amount",
            amount,
            "--fee-rate-sats-per-vbyte",
            fee_rate
        )
        .out_json()
        .await?;

        let gateway_cli_version = crate::util::GatewayCli::version_or_default().await;
        let txid: bitcoin::Txid = if gateway_cli_version >= *VERSION_0_11_0_ALPHA {
            // New format: JSON object with "txid" field
            serde_json::from_value(value["txid"].clone())?
        } else {
            // Old format: raw txid string
            serde_json::from_value(value)?
        };
        Ok(txid)
    }

    pub async fn pegout(
        &self,
        fed_id: String,
        amount: u64,
        address: Address,
    ) -> Result<WithdrawResponse> {
        let value = cmd!(
            self,
            "ecash",
            "pegout",
            "--federation-id",
            fed_id,
            "--amount",
            amount,
            "--address",
            address
        )
        .out_json()
        .await?;
        Ok(serde_json::from_value(value)?)
    }

    /// Sweeps the gateway's entire ecash balance for a federation on chain via
    /// `--amount all`.
    pub async fn pegout_all(&self, fed_id: String, address: Address) -> Result<WithdrawResponse> {
        let value = cmd!(
            self,
            "ecash",
            "pegout",
            "--federation-id",
            fed_id,
            "--amount",
            "all",
            "--address",
            address
        )
        .out_json()
        .await?;
        Ok(serde_json::from_value(value)?)
    }
}

#[derive(Clone)]
pub struct Gatewayd {
    pub(crate) process: ProcessHandle,
    pub ln: LightningNode,
    pub addr: String,
    pub(crate) lightning_node_addr: String,
    pub gatewayd_version: Version,
    pub gw_name: String,
    pub log_path: PathBuf,
    pub gw_port: u16,
    pub ldk_port: u16,
    pub metrics_port: u16,
    pub gateway_id: String,
    pub iroh_gateway_id: Option<String>,
    pub iroh_port: u16,
    pub node_id: iroh_base::NodeId,
    pub gateway_index: usize,
    /// The gateway's data directory (`FM_GATEWAY_DATA_DIR`), used to locate the
    /// `gatewaydv2-cli` admin Unix socket for v2 gateways.
    pub data_dir: PathBuf,
    /// Whether this is the `gatewaydv2` (LDK + LNv2 only) daemon, driven
    /// through the `gatewaydv2-cli` admin CLI instead of the v1 HTTP
    /// `gateway-cli`.
    pub v2: bool,
}

impl Gatewayd {
    pub async fn new(
        process_mgr: &ProcessManager,
        ln: LightningNode,
        gateway_index: usize,
    ) -> Result<Self> {
        Self::new_inner(process_mgr, ln, gateway_index, false).await
    }

    /// Like [`Self::new`], but spawns the `gatewaydv2` binary (the LDK + LNv2
    /// only gateway) instead of `gatewayd`.
    pub async fn new_v2(
        process_mgr: &ProcessManager,
        ln: LightningNode,
        gateway_index: usize,
    ) -> Result<Self> {
        Self::new_inner(process_mgr, ln, gateway_index, true).await
    }

    async fn new_inner(
        process_mgr: &ProcessManager,
        ln: LightningNode,
        gateway_index: usize,
        v2: bool,
    ) -> Result<Self> {
        let ln_type = ln.ln_type();
        let (gw_name, port, lightning_node_port, metrics_port) = match &ln {
            LightningNode::Lnd(_) => (
                "gatewayd-lnd".to_string(),
                process_mgr.globals.FM_PORT_GW_LND,
                process_mgr.globals.FM_PORT_LND_LISTEN,
                process_mgr.globals.FM_PORT_GW_LND_METRICS,
            ),
            LightningNode::Ldk {
                name,
                gw_port,
                ldk_port,
                metrics_port,
            } => (
                name.to_owned(),
                gw_port.to_owned(),
                ldk_port.to_owned(),
                metrics_port.to_owned(),
            ),
        };
        let test_dir = &process_mgr.globals.FM_TEST_DIR;
        let data_dir = format!("{}/{gw_name}", utf8(test_dir));
        // gatewaydv2 serves its public API unversioned at the URL root, so its
        // registered URL is bare; v1 gatewayd nests its API under `/v1`. This
        // matters for consumers that join paths relative to the registered URL
        // (e.g. recurringd's LNURL verify route) — the LNv2 client itself joins
        // absolute paths, which ignore the base URL's path either way.
        let addr = if v2 {
            format!("http://127.0.0.1:{port}/")
        } else {
            format!("http://127.0.0.1:{port}/{V1_API_ENDPOINT}")
        };
        let lightning_node_addr = format!("127.0.0.1:{lightning_node_port}");
        let iroh_endpoint = process_mgr
            .globals
            .gatewayd_overrides
            .gateway_iroh_endpoints
            .get(gateway_index)
            .expect("No gateway for index");

        let mut gateway_env: HashMap<String, String> = HashMap::from_iter([
            (FM_GATEWAY_DATA_DIR_ENV.to_owned(), data_dir.clone()),
            (
                FM_GATEWAY_LISTEN_ADDR_ENV.to_owned(),
                format!("127.0.0.1:{port}"),
            ),
            (FM_GATEWAY_API_ADDR_ENV.to_owned(), addr.clone()),
            (FM_PORT_LDK_ENV.to_owned(), lightning_node_port.to_string()),
            (
                FM_GATEWAY_IROH_LISTEN_ADDR_ENV.to_owned(),
                format!("127.0.0.1:{}", iroh_endpoint.port()),
            ),
            (
                FM_GATEWAY_IROH_SECRET_KEY_OVERRIDE_ENV.to_owned(),
                iroh_endpoint.secret_key(),
            ),
            (
                FM_GATEWAY_METRICS_LISTEN_ADDR_ENV.to_owned(),
                format!("127.0.0.1:{metrics_port}"),
            ),
        ]);

        let gatewayd_version = crate::util::Gatewayd::version_or_default().await;

        if ln_type == LightningNodeType::Ldk {
            gateway_env.insert("FM_LDK_ALIAS".to_owned(), gw_name.clone());
        }

        // Both the plain and legacy `NodeTicket` override formats are exported
        // globally under separate env vars (see `net_overrides`), so gateways of
        // any version read the one they understand without a per-version branch
        // here.

        let process = if v2 {
            // gatewaydv2 uses the stripped (no `FM_GATEWAY_` prefix) env names and
            // has no lightning-backend subcommand (it is LDK-only). Bitcoind /
            // esplora config is inherited from the globally exported env.
            gateway_env.insert("FM_DATA_DIR".to_owned(), data_dir.clone());
            gateway_env.insert("FM_API_ADDR".to_owned(), format!("127.0.0.1:{port}"));
            gateway_env.insert("FM_LDK_ADDR".to_owned(), lightning_node_addr.clone());
            gateway_env.insert(
                "FM_NETWORK".to_owned(),
                process_mgr.globals.FM_GATEWAY_NETWORK.clone(),
            );
            process_mgr
                .spawn_daemon(&gw_name, cmd!(crate::util::GatewaydV2).envs(gateway_env))
                .await?
        } else {
            process_mgr
                .spawn_daemon(
                    &gw_name,
                    cmd!(crate::util::Gatewayd, ln_type).envs(gateway_env),
                )
                .await?
        };

        let timeout = if is_env_var_set(FM_PRE_DKG_ENV) {
            Duration::from_secs(300)
        } else {
            Duration::from_secs(60)
        };
        let (gateway_id, iroh_gateway_id) = poll_with_timeout(
            "waiting for gateway to be ready to respond to rpc",
            timeout,
            || async {
                if v2 {
                    // gatewaydv2 is driven through the `gatewaydv2-cli` admin CLI
                    // over its Unix socket. It has no gateway identity key and
                    // registers no pubkey, so `info` responding over the socket is
                    // sufficient readiness. Nothing reads a gatewaydv2 gateway id.
                    let mut argv = get_gatewayv2_cli_path();
                    argv.push("--data-dir".to_string());
                    argv.push(data_dir.clone());
                    cmd!(argv, "info")
                        .out_json()
                        .await
                        .map_err(ControlFlow::Continue)?;
                    return Ok((String::new(), None));
                }

                // Once the gateway id is available via RPC, the gateway is ready
                let info = cmd!(
                    crate::util::get_gateway_cli_path(),
                    "--rpcpassword",
                    "theresnosecondbest",
                    "-a",
                    addr,
                    "info"
                )
                .out_json()
                .await
                .map_err(ControlFlow::Continue)?;
                let (gateway_id, iroh_gateway_id) = if gatewayd_version < *VERSION_0_10_0_ALPHA {
                    let gateway_id = info["gateway_id"]
                        .as_str()
                        .context("gateway_id must be a string")
                        .map_err(ControlFlow::Break)?
                        .to_owned();
                    (gateway_id, None)
                } else {
                    let gateway_id = info["registrations"]["http"][1]
                        .as_str()
                        .context("gateway id must be a string")
                        .map_err(ControlFlow::Break)?
                        .to_owned();
                    let iroh_gateway_id = Some(
                        info["registrations"]["iroh"][1]
                            .as_str()
                            .context("gateway id must be a string")
                            .map_err(ControlFlow::Break)?
                            .to_owned(),
                    );
                    (gateway_id, iroh_gateway_id)
                };

                Ok((gateway_id, iroh_gateway_id))
            },
        )
        .await?;

        let log_path = process_mgr
            .globals
            .FM_LOGS_DIR
            .join(format!("{gw_name}.log"));
        let gatewayd = Self {
            process,
            ln,
            addr,
            lightning_node_addr,
            gatewayd_version,
            gw_name,
            log_path,
            gw_port: port,
            ldk_port: lightning_node_port,
            metrics_port,
            gateway_id,
            iroh_gateway_id,
            iroh_port: iroh_endpoint.port(),
            node_id: iroh_endpoint.node_id(),
            gateway_index,
            data_dir: PathBuf::from(data_dir),
            v2,
        };

        Ok(gatewayd)
    }

    pub async fn terminate(self) -> Result<()> {
        self.process.terminate().await
    }

    pub fn set_lightning_node(&mut self, ln_node: LightningNode) {
        self.ln = ln_node;
    }

    pub async fn stop_lightning_node(&mut self) -> Result<()> {
        info!(target: LOG_DEVIMINT, "Stopping lightning node");
        match self.ln.clone() {
            LightningNode::Lnd(lnd) => lnd.terminate().await,
            LightningNode::Ldk {
                name: _,
                gw_port: _,
                ldk_port: _,
                metrics_port: _,
            } => {
                // This is not implemented because the LDK node lives in
                // the gateway process and cannot be stopped independently.
                unimplemented!("LDK node termination not implemented")
            }
        }
    }

    /// Stops the gateway, leaving its data directory in place.
    pub async fn stop(&self) -> Result<()> {
        self.process.terminate().await
    }

    /// Stops the gateway, unless [`Self::stop`] already has, and starts it
    /// again on the same data directory. Returns the handle of the new
    /// process, which lives as long as that handle does.
    pub async fn restart(&self, process_mgr: &ProcessManager) -> Result<Self> {
        self.stop().await?;

        Self::new_inner(process_mgr, self.ln.clone(), self.gateway_index, self.v2).await
    }

    /// Restarts the gateway using the provided `bin_path`, which is useful for
    /// testing upgrades.
    pub async fn restart_with_bin(
        &mut self,
        process_mgr: &ProcessManager,
        gatewayd_path: &PathBuf,
        gateway_cli_path: &PathBuf,
    ) -> Result<()> {
        let ln = self.ln.clone();

        self.process.terminate().await?;
        // TODO: Audit that the environment access only happens in single-threaded code.
        unsafe { std::env::set_var("FM_GATEWAYD_BASE_EXECUTABLE", gatewayd_path) };
        // TODO: Audit that the environment access only happens in single-threaded code.
        unsafe { std::env::set_var("FM_GATEWAY_CLI_BASE_EXECUTABLE", gateway_cli_path) };

        let gatewayd_version = crate::util::Gatewayd::version_or_default().await;
        let new_ln = ln;
        let new_gw = Self::new(process_mgr, new_ln.clone(), self.gateway_index).await?;
        self.process = new_gw.process;
        self.set_lightning_node(new_ln);
        let gateway_cli_version = crate::util::GatewayCli::version_or_default().await;
        info!(
            target: LOG_DEVIMINT,
            ?gatewayd_version,
            ?gateway_cli_version,
            "upgraded gatewayd and gateway-cli"
        );
        Ok(())
    }

    pub fn client(&self) -> GatewayClient {
        GatewayClient::new(self)
    }
}
