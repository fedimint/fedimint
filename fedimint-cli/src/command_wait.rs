use std::future::pending;
use std::time::Duration;

use anyhow::format_err;
use fedimint_client::Client;
use fedimint_core::runtime;
use fedimint_core::util::{backoff_util, retry};
use fedimint_logging::LOG_CLIENT;
use fedimint_wallet_client::WalletClientModule;
use fedimint_wallet_client::api::WalletFederationApi;
use tracing::info;

use crate::cli::Opts;
use crate::{CliError, CliOutput, CliOutputResult, CliResultExt, FedimintCli};

impl FedimintCli {
    /// Retry the wallet consensus height, reopening the client for each
    /// attempt.
    pub(super) async fn wait_block_count(&self, cli: &Opts, target: u64) -> CliOutputResult {
        retry(
            "wait_block_count",
            backoff_util::custom_backoff(Duration::from_millis(100), Duration::from_secs(5), None),
            || async {
                let client = self.client_open(cli).await?;
                let wallet = client.get_first_module::<WalletClientModule>()?;
                let count = client
                    .api()
                    .with_module(wallet.id)
                    .fetch_consensus_block_count()
                    .await?;
                if target <= count {
                    Ok(CliOutput::WaitBlockCount { reached: count })
                } else {
                    info!(target: LOG_CLIENT, current=count, target, "Block count not reached");
                    Err(format_err!("target not reached"))
                }
            },
        )
        .await
        .map_err_cli()
    }

    pub(super) async fn wait_complete(
        &self,
        cli: &Opts,
        timeout: Option<Duration>,
    ) -> CliOutputResult {
        let client = self.client_open(cli).await?;
        let wait = client.wait_for_all_active_state_machines();
        if let Some(timeout) = timeout {
            if runtime::timeout(timeout, wait).await.is_err() {
                return Err(wait_timeout_error(&client, timeout).await);
            }
        } else {
            wait.await;
        }
        Ok(CliOutput::Raw(serde_json::Value::Null))
    }

    /// Keep the client alive while giving background networking a chance to
    /// start.
    pub(super) async fn wait_with_networking(
        &self,
        cli: &Opts,
        seconds: Option<Duration>,
    ) -> CliOutputResult {
        let client = self.client_open(cli).await?;
        // Trigger a network call so background work can make progress while waiting.
        client
            .task_group()
            .spawn_cancellable("fedimint-cli dev wait: init networking", {
                // The command owns the handle that shuts down this task group.
                let api = client.api_clone();
                async move {
                    let _ = api.session_count().await;
                }
            });
        if let Some(duration) = seconds {
            runtime::sleep(duration).await;
        } else {
            pending::<()>().await;
        }
        Ok(CliOutput::Raw(serde_json::Value::Null))
    }
}

async fn wait_timeout_error(client: &Client, timeout: Duration) -> CliError {
    // Recovery can start state machines without an operation log entry.
    // Report their identifiers without dumping the state (which can contain notes).
    let states = client.executor().get_active_states().await;
    let mut dbtx = client.db().begin_transaction_nc().await;
    let mut pending = Vec::new();
    for (state, _) in states {
        let id = state.operation_id();
        let account = Client::operation_account_dbtx(&mut dbtx, id).await;
        pending.push(format!(
            "{} (module {}, account {account})",
            id.fmt_full(),
            state.module_instance_id()
        ));
    }
    CliError {
        error: format!(
            "Timed out after {timeout:?} waiting for state machines, pending operations: {pending:?}"
        ),
    }
}
