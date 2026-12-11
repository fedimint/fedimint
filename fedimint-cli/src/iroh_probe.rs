//! `dev iroh-probe`: phase-by-phase timing of iroh guardian connections.

use std::collections::BTreeMap;
use std::str::FromStr as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fedimint_api_client::download_from_invite_code;
use fedimint_connectors::ConnectorRegistry;
use fedimint_connectors::iroh::probe::{IrohProbeOpts, IrohProbeReport, IrohStack, iroh_probe};
use fedimint_core::invite_code::InviteCode;
use fedimint_core::module::ApiMethod;
use fedimint_core::runtime;
use fedimint_core::time::now;
use fedimint_core::util::SafeUrl;
use fedimint_logging::LOG_CLIENT;
use futures::future::join_all;
use serde::Serialize;
use serde_json::Value;
use tracing::info;

use crate::cli::{IrohProbeArgs, Opts};
use crate::{CliError, CliOutput, CliOutputResult, CliResultExt as _};

/// Path marking an `iroh://` url as an Iroh 1.x-only identity.
const IROH_NEXT_PATH: &str = "/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum IrohProbeStack {
    /// Iroh 0.35
    Stable,
    /// Iroh 1.x
    Next,
    Both,
}

/// Probe parameters, as resolved from [`IrohProbeArgs`].
#[derive(Debug, Clone)]
struct ProbeParams {
    urls: Vec<SafeUrl>,
    download_config: bool,
    config_timeout: Duration,
    stack: IrohProbeStack,
    rounds: usize,
    round_interval: Duration,
    iroh_enable_dht: bool,
    lookup_timeout: Duration,
    connect_timeout: Duration,
    requests: usize,
    request_interval: Duration,
    request_timeout: Duration,
    method: String,
    params: Value,
    hold: Duration,
}

/// Run `dev iroh-probe`.
pub(crate) async fn run_command(cli: &Opts, args: IrohProbeArgs) -> CliOutputResult {
    let invite_code = args
        .invite_code
        .as_deref()
        .map(InviteCode::from_str)
        .transpose()
        .map_err(|_| CliError {
            error: "Invalid invite code".to_owned(),
        })?;
    let params = ProbeParams {
        params: serde_json::from_str(&args.params).map_err_cli_msg("--params is not valid JSON")?,
        urls: args.urls,
        download_config: !args.no_config_download,
        config_timeout: Duration::from_secs(args.config_timeout_seconds),
        stack: args.stack,
        rounds: args.rounds,
        round_interval: Duration::from_secs(args.round_interval_seconds),
        iroh_enable_dht: cli.iroh_enable_dht(),
        lookup_timeout: Duration::from_secs(args.lookup_timeout_seconds),
        connect_timeout: Duration::from_secs(args.connect_timeout_seconds),
        requests: args.requests,
        request_interval: Duration::from_millis(args.request_interval_ms),
        request_timeout: Duration::from_secs(args.request_timeout_seconds),
        method: args.method,
        hold: Duration::from_secs(args.hold_seconds),
    };

    let connectors = cli.make_endpoints().await.map_err_cli()?;
    let output = run(&connectors, invite_code.as_ref(), params)
        .await
        .map_err_cli()?;
    let output_json = serde_json::to_value(&output).expect("probe output is serializable");

    if args.require_healthy && !output.all_healthy() {
        return Err(CliError {
            error: format!("not every iroh probe was healthy: {output_json}"),
        });
    }

    Ok(CliOutput::Raw(output_json))
}

#[derive(Debug, Serialize)]
struct IrohProbeOutput {
    /// Set if an invite code was given and the full guardian list was
    /// requested
    #[serde(skip_serializing_if = "Option::is_none")]
    config_download: Option<ConfigDownloadReport>,
    probes: Vec<ProbeEntry>,
    /// Aggregates keyed by `<target>/<stack>`
    summary: BTreeMap<String, ProbeSummary>,
}

impl IrohProbeOutput {
    fn all_healthy(&self) -> bool {
        self.summary
            .values()
            .all(|summary| summary.healthy == summary.probes)
            && self
                .probes
                .iter()
                .all(|probe| matches!(probe.result, ProbeResult::Report(_)))
    }
}

#[derive(Debug, Serialize)]
struct ConfigDownloadReport {
    elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct ProbeEntry {
    round: usize,
    /// Peer id if known, the url otherwise
    target: String,
    url: SafeUrl,
    started_unix_secs: u64,
    #[serde(flatten)]
    result: ProbeResult,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum ProbeResult {
    Report(Box<IrohProbeReport>),
    SetupError { error: String },
}

#[derive(Debug, Default, Serialize)]
struct ProbeSummary {
    probes: usize,
    healthy: usize,
    connect_failures: usize,
    requests: usize,
    request_failures: usize,
    /// Connections that closed while being held open
    hold_closes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    connect_ms: Option<Percentiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_ms: Option<Percentiles>,
    sent_packets: u64,
    lost_packets: u64,
}

#[derive(Debug, Serialize)]
struct Percentiles {
    min: u64,
    median: u64,
    max: u64,
}

impl Percentiles {
    fn new(mut values: Vec<u64>) -> Option<Self> {
        values.sort_unstable();
        Some(Self {
            min: *values.first()?,
            median: values[values.len() / 2],
            max: *values.last()?,
        })
    }
}

fn elapsed_ms(since: SystemTime) -> u64 {
    // A clock stepping backwards reads as no time having passed.
    let elapsed = now().duration_since(since).unwrap_or_default();
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

/// Resolve which endpoints to probe: explicit urls, or the guardians of an
/// invite code.
///
/// Downloading the config yields every guardian rather than just the ones in
/// the invite code, but it is itself an API request to the federation under
/// investigation. If it fails the probe carries on with the invite's peers.
async fn probe_targets(
    connectors: &ConnectorRegistry,
    invite_code: Option<&InviteCode>,
    args: &ProbeParams,
) -> (Option<ConfigDownloadReport>, Vec<(String, SafeUrl)>) {
    let mut targets = args
        .urls
        .iter()
        .map(|url| (url.to_string(), url.clone()))
        .collect::<Vec<_>>();
    let mut config_download = None;

    if let Some(invite_code) = invite_code {
        let mut peers = invite_code.peers();

        if args.download_config {
            let started = now();
            let result = runtime::timeout(
                args.config_timeout,
                download_from_invite_code(connectors, invite_code),
            )
            .await;
            let error = match result {
                Ok(Ok((config, _api))) => {
                    peers = config
                        .global
                        .api_endpoints
                        .into_iter()
                        .map(|(peer_id, peer_url)| (peer_id, peer_url.url))
                        .collect();
                    None
                }
                Ok(Err(err)) => Some(format!("{err:#}")),
                Err(_) => Some(format!("timed out after {:?}", args.config_timeout)),
            };
            config_download = Some(ConfigDownloadReport {
                elapsed_ms: elapsed_ms(started),
                error,
            });
        }

        targets.extend(
            peers
                .into_iter()
                .map(|(peer_id, url)| (format!("peer-{peer_id}"), url)),
        );
    }

    targets.retain(|(_, url)| url.scheme() == "iroh");

    (config_download, targets)
}

fn stacks_for(url: &SafeUrl, stack: IrohProbeStack) -> Vec<IrohStack> {
    // An Iroh 1.x-only identity has nothing listening on 0.35.
    if url.path() == IROH_NEXT_PATH {
        return match stack {
            IrohProbeStack::Stable => Vec::new(),
            IrohProbeStack::Next | IrohProbeStack::Both => vec![IrohStack::Next],
        };
    }
    match stack {
        IrohProbeStack::Stable => vec![IrohStack::Stable],
        IrohProbeStack::Next => vec![IrohStack::Next],
        IrohProbeStack::Both => vec![IrohStack::Stable, IrohStack::Next],
    }
}

fn stack_name(stack: IrohStack) -> &'static str {
    match stack {
        IrohStack::Stable => "stable",
        IrohStack::Next => "next",
    }
}

async fn run(
    connectors: &ConnectorRegistry,
    invite_code: Option<&InviteCode>,
    args: ProbeParams,
) -> anyhow::Result<IrohProbeOutput> {
    let (config_download, targets) = probe_targets(connectors, invite_code, &args).await;
    anyhow::ensure!(!targets.is_empty(), "no iroh endpoints to probe");

    let method = ApiMethod::Core(args.method.clone());
    let mut probes = Vec::new();
    let mut summaries = BTreeMap::<String, Vec<IrohProbeReport>>::new();

    for round in 0..args.rounds {
        if round != 0 {
            runtime::sleep(args.round_interval).await;
        }

        let started_unix_secs = now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since_epoch| since_epoch.as_secs());

        let mut round_probes = Vec::new();
        for (target, url) in &targets {
            for stack in stacks_for(url, args.stack) {
                let opts = IrohProbeOpts {
                    url: url.clone(),
                    stack,
                    iroh_dns: None,
                    iroh_enable_dht: args.iroh_enable_dht,
                    iroh_p2p: true,
                    lookup_timeout: args.lookup_timeout,
                    connect_timeout: args.connect_timeout,
                    requests: args.requests,
                    request_interval: args.request_interval,
                    request_timeout: args.request_timeout,
                    method: method.clone(),
                    params: args.params.clone(),
                    hold: args.hold,
                };
                round_probes.push(async move {
                    (target.clone(), url.clone(), stack, iroh_probe(opts).await)
                });
            }
        }

        for (target, url, stack, result) in join_all(round_probes).await {
            // The report is only printed once all rounds are done, so log each
            // result as it comes in for anyone watching a long run.
            match &result {
                Ok(report) => info!(
                    target: LOG_CLIENT,
                    round,
                    %target,
                    stack = stack_name(stack),
                    healthy = report.is_healthy(),
                    connect_ms = report.connect.elapsed_ms,
                    connect_error = ?report.connect.error,
                    "Iroh probe finished"
                ),
                Err(err) => info!(
                    target: LOG_CLIENT,
                    round,
                    %target,
                    stack = stack_name(stack),
                    err = %format!("{err:#}"),
                    "Iroh probe could not be set up"
                ),
            }
            let result = match result {
                Ok(report) => {
                    summaries
                        .entry(format!("{target}/{}", stack_name(stack)))
                        .or_default()
                        .push(report.clone());
                    ProbeResult::Report(Box::new(report))
                }
                Err(err) => ProbeResult::SetupError {
                    error: format!("{err:#}"),
                },
            };
            probes.push(ProbeEntry {
                round,
                target,
                url,
                started_unix_secs,
                result,
            });
        }
    }

    let summary = summaries
        .into_iter()
        .map(|(key, reports)| (key, summarize(&reports)))
        .collect();

    Ok(IrohProbeOutput {
        config_download,
        probes,
        summary,
    })
}

fn summarize(reports: &[IrohProbeReport]) -> ProbeSummary {
    let connected = || {
        reports
            .iter()
            .filter(|report| report.connect.error.is_none())
    };
    let requests = || reports.iter().flat_map(|report| report.requests.iter());

    ProbeSummary {
        probes: reports.len(),
        healthy: reports.iter().filter(|report| report.is_healthy()).count(),
        connect_failures: reports.len() - connected().count(),
        requests: requests().count(),
        request_failures: requests().filter(|request| request.error.is_some()).count(),
        hold_closes: reports
            .iter()
            .filter(|report| {
                report
                    .hold
                    .as_ref()
                    .is_some_and(|hold| hold.closed.is_some())
            })
            .count(),
        connect_ms: Percentiles::new(
            connected()
                .map(|report| report.connect.elapsed_ms)
                .collect(),
        ),
        request_ms: Percentiles::new(
            requests()
                .filter(|request| request.error.is_none())
                .map(|request| request.elapsed_ms)
                .collect(),
        ),
        sent_packets: reports
            .iter()
            .filter_map(|report| report.stats.as_ref())
            .map(|stats| stats.sent_packets)
            .sum(),
        lost_packets: reports
            .iter()
            .filter_map(|report| report.stats.as_ref())
            .map(|stats| stats.lost_packets)
            .sum(),
    }
}

#[cfg(test)]
mod tests;
