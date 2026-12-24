use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::future::{Future, ready};
use std::mem;
use std::pin::{Pin, pin};
use std::time::Duration;

use fedimint_connectors::ServerResult;
use fedimint_connectors::error::ServerError;
use fedimint_core::task::{MaybeSend, MaybeSync, sleep};
use fedimint_core::{NumPeers, NumPeersExt as _, PeerId, maybe_add_send, maybe_add_send_sync};
use futures::future::{Fuse, FusedFuture as _, FutureExt as _};
use futures::stream::{FuturesUnordered, StreamExt as _};

/// Fedimint query strategy
///
/// Due to federated security model each Fedimint client API call to the
/// Federation might require a different way to process one or more required
/// responses from the Federation members. This trait abstracts away the details
/// of each specific strategy for the generic client Api code.
pub trait QueryStrategy<IR, OR = IR> {
    /// Processes a peer's response.
    ///
    /// A strategy that verifies responses awaits the verification, so a heavy
    /// one can run off the async workers.
    fn process(
        &mut self,
        peer_id: PeerId,
        response: IR,
    ) -> impl Future<Output = QueryStep<OR>> + MaybeSend;

    /// Called when a peer's request fails, so a strategy can tell "still
    /// waiting" apart from "will never answer".
    ///
    /// Defaults to [`QueryStep::Continue`], leaving failed peers entirely to
    /// the caller's error accounting, which is what every strategy other than
    /// [`ThresholdAgreement`] wants.
    fn process_error(&mut self, _peer_id: PeerId, _error: &ServerError) -> QueryStep<OR> {
        QueryStep::Continue
    }
}

/// Results from the strategy handling a response from a peer
///
/// Note that the implementation driving the [`QueryStrategy`] returning
/// [`QueryStep`] is responsible from remembering and collecting errors
/// for each peer.
#[derive(Debug)]
pub enum QueryStep<R> {
    /// Retry requests to this peers
    Retry(BTreeSet<PeerId>),
    /// Do nothing yet, keep waiting for requests
    Continue,
    /// Return the successful result
    Success(R),
    /// A non-retryable failure has occurred
    Failure(ServerError),
}

/// Returns when we obtain the first valid responses. RPC call errors or
/// invalid responses are not retried.
pub struct FilterMap<R, T> {
    filter_map: Box<maybe_add_send_sync!(dyn Fn(R) -> ServerResult<T>)>,
}

impl<R, T> FilterMap<R, T> {
    pub fn new(
        filter_map: impl Fn(R) -> ServerResult<T> + MaybeSend + MaybeSync + 'static,
    ) -> Self {
        Self {
            filter_map: Box::new(filter_map),
        }
    }
}

impl<R, T: MaybeSend> QueryStrategy<R, T> for FilterMap<R, T> {
    fn process(
        &mut self,
        _peer: PeerId,
        response: R,
    ) -> impl Future<Output = QueryStep<T>> + MaybeSend {
        ready(match (self.filter_map)(response) {
            Ok(value) => QueryStep::Success(value),
            Err(e) => QueryStep::Failure(e),
        })
    }
}

/// Returns when we obtain a threshold of valid responses. RPC call errors or
/// invalid responses are not retried.
pub struct FilterMapThreshold<R, T> {
    filter_map: Box<maybe_add_send_sync!(dyn Fn(PeerId, R) -> FilterMapFuture<T>)>,
    filtered_responses: BTreeMap<PeerId, T>,
    threshold: usize,
}

type FilterMapFuture<T> = Pin<Box<maybe_add_send!(dyn Future<Output = ServerResult<T>>)>>;

impl<R, T> FilterMapThreshold<R, T> {
    /// The verifier runs once per response and is awaited, so pairings and
    /// other heavy checks can go on the blocking pool.
    pub fn new<Fut>(
        verifier: impl Fn(PeerId, R) -> Fut + MaybeSend + MaybeSync + 'static,
        num_peers: NumPeers,
    ) -> Self
    where
        Fut: Future<Output = ServerResult<T>> + MaybeSend + 'static,
    {
        Self {
            filter_map: Box::new(move |peer, response| Box::pin(verifier(peer, response))),
            filtered_responses: BTreeMap::new(),
            threshold: num_peers.threshold(),
        }
    }
}

impl<R: MaybeSend, T: MaybeSend> QueryStrategy<R, BTreeMap<PeerId, T>>
    for FilterMapThreshold<R, T>
{
    async fn process(&mut self, peer: PeerId, response: R) -> QueryStep<BTreeMap<PeerId, T>> {
        match (self.filter_map)(peer, response).await {
            Ok(response) => {
                self.filtered_responses.insert(peer, response);

                if self.filtered_responses.len() == self.threshold {
                    QueryStep::Success(mem::take(&mut self.filtered_responses))
                } else {
                    QueryStep::Continue
                }
            }
            Err(e) => QueryStep::Failure(e),
        }
    }
}

/// Returns when we obtain a threshold of identical responses. Responses are not
/// assumed to be static and may be updated by the peers; on failure to
/// establish consensus with a threshold of responses, we retry the requests.
/// RPC call errors are not retried.
pub struct ThresholdConsensus<R> {
    responses: BTreeMap<PeerId, R>,
    retry: BTreeSet<PeerId>,
    threshold: usize,
}

impl<R> ThresholdConsensus<R> {
    pub fn new(num_peers: NumPeers) -> Self {
        Self {
            responses: BTreeMap::new(),
            retry: BTreeSet::new(),
            threshold: num_peers.threshold(),
        }
    }
}

impl<R: Eq + Clone + MaybeSend> QueryStrategy<R> for ThresholdConsensus<R> {
    fn process(
        &mut self,
        peer: PeerId,
        response: R,
    ) -> impl Future<Output = QueryStep<R>> + MaybeSend {
        self.responses.insert(peer, response.clone());

        if self.responses.values().filter(|r| **r == response).count() == self.threshold {
            return ready(QueryStep::Success(response));
        }

        assert!(self.retry.insert(peer));

        ready(if self.retry.len() == self.threshold {
            QueryStep::Retry(mem::take(&mut self.retry))
        } else {
            QueryStep::Continue
        })
    }
}

/// Returns the response a threshold of peers agree on, or - when they do not
/// converge - every answer received, as `Err`.
///
/// Like [`ThresholdConsensus`] it counts identical responses across *all*
/// peers rather than the first `threshold` to reply, so one lagging peer
/// cannot mask an agreement that exists among the others.
///
/// Unlike it, a disagreement is never retried. A peer that has fallen behind
/// may never converge, and re-requesting it renews the transport timeout
/// indefinitely. Asking each peer exactly once is what bounds the call.
///
/// Healthy peers apply a consensus item a moment apart, so a value that such an
/// item changes can differ between them for that moment. To get past it, use
/// [`FederationApiExt::request_threshold_agreement`].
///
/// [`FederationApiExt::request_threshold_agreement`]: crate::api::FederationApiExt::request_threshold_agreement
pub struct ThresholdAgreement<R> {
    responses: BTreeMap<PeerId, R>,
    errors: usize,
    threshold: usize,
    total: usize,
}

impl<R> ThresholdAgreement<R> {
    pub fn new(num_peers: NumPeers) -> Self {
        Self {
            responses: BTreeMap::new(),
            errors: 0,
            threshold: num_peers.threshold(),
            total: num_peers.total(),
        }
    }

    /// Every peer has answered one way or the other without any value reaching
    /// a threshold, so waiting longer cannot help.
    fn diverged(&mut self) -> Option<QueryStep<Result<R, BTreeMap<PeerId, R>>>> {
        if self.responses.len() + self.errors < self.total {
            return None;
        }

        // Below a threshold of responses the useful complaint is that too few
        // peers answered, not that they disagreed. Stay quiet and let the
        // caller report the peer errors it collected.
        if self.responses.len() < self.threshold {
            return None;
        }

        Some(QueryStep::Success(Err(mem::take(&mut self.responses))))
    }
}

impl<R: Eq + Clone + MaybeSend> QueryStrategy<R, Result<R, BTreeMap<PeerId, R>>>
    for ThresholdAgreement<R>
{
    fn process(
        &mut self,
        peer: PeerId,
        response: R,
    ) -> impl Future<Output = QueryStep<Result<R, BTreeMap<PeerId, R>>>> + MaybeSend {
        self.responses.insert(peer, response.clone());

        if self.responses.values().filter(|r| **r == response).count() == self.threshold {
            return ready(QueryStep::Success(Ok(response)));
        }

        ready(self.diverged().unwrap_or(QueryStep::Continue))
    }

    fn process_error(
        &mut self,
        _peer: PeerId,
        _error: &ServerError,
    ) -> QueryStep<Result<R, BTreeMap<PeerId, R>>> {
        self.errors += 1;

        self.diverged().unwrap_or(QueryStep::Continue)
    }
}

/// How long [`threshold_agreement_with_retry`] goes on after the first
/// disagreement.
const DISAGREEMENT_BUDGET: Duration = Duration::from_secs(2);
/// The pause before peers that disagree are asked again, growing up to the
/// maximum.
const DISAGREEMENT_PAUSE_MIN: Duration = Duration::from_millis(150);
const DISAGREEMENT_PAUSE_MAX: Duration = Duration::from_millis(400);

/// Returns the answer a threshold of peers agree on, or - when they still
/// disagree after [`DISAGREEMENT_BUDGET`] - the latest answer of each, as
/// `Ok(Err(_))`. Fails with the peer errors when too many peers fail for a
/// threshold to answer at all.
///
/// The peers are asked in rounds. Once a threshold has answered or, after the
/// first disagreement, failed in a round without agreeing, there is a short
/// pause, in which further answers still count. After it a new round starts,
/// and every peer is asked again unless its last request is still running. Only
/// answers that arrived in the same round are counted together: with older
/// ones, a single peer could complete a threshold for a value that the others
/// have already moved on from.
///
/// This is not a [`QueryStrategy`], as a strategy only gets to act when a
/// request completes, and this has to end on time even if none does.
pub(crate) async fn threshold_agreement_with_retry<R, Fut>(
    peers: &BTreeSet<PeerId>,
    request: impl Fn(PeerId) -> Fut,
) -> Result<Result<R, BTreeMap<PeerId, R>>, BTreeMap<PeerId, ServerError>>
where
    R: Eq,
    Fut: Future<Output = ServerResult<R>>,
{
    let num_peers = peers.to_num_peers();
    let ask = |peer: PeerId| request(peer).map(move |result| (peer, result));

    let mut running: FuturesUnordered<_> = peers.iter().copied().map(ask).collect();
    // The peers whose request completed in this round, with an answer or an error
    let mut idle = BTreeSet::new();
    let mut answers = BTreeMap::new();
    // The peers whose answer arrived in this round
    let mut answered = BTreeSet::new();
    let mut errors = BTreeMap::new();
    let mut next_pause = DISAGREEMENT_PAUSE_MIN;
    let mut pause = pin!(Fuse::terminated());
    // Starts with the first disagreement
    let mut budget = pin!(Fuse::terminated());

    loop {
        tokio::select! {
            biased;
            Some((peer, result)) = running.next() => {
                idle.insert(peer);
                match result {
                    Ok(answer) => {
                        answers.insert(peer, answer);
                        answered.insert(peer);
                        let votes = answered
                            .iter()
                            .filter(|other| answers.get(other) == answers.get(&peer))
                            .count();
                        if votes >= num_peers.threshold() {
                            return Ok(Ok(answers.remove(&peer).expect("Was just inserted")));
                        }
                    }
                    // Once a threshold has answered, the disagreement is what
                    // matters, and a peer that fails just has no vote.
                    Err(error) if budget.is_terminated() => {
                        errors.insert(peer, error);
                        if errors.len() >= num_peers.one_honest() {
                            return Err(errors);
                        }
                    }
                    Err(_) => {}
                }
            }
            () = &mut budget => return Ok(Err(answers)),
            () = &mut pause => {
                answered.clear();
                running.extend(mem::take(&mut idle).into_iter().map(ask));
            }
        }

        // The first disagreement takes a threshold of answers. In later rounds
        // peers that failed count too, or a peer that fails once while another is
        // silent would end the retries.
        let finished = if budget.is_terminated() {
            answered.len()
        } else {
            idle.len()
        };
        if finished >= num_peers.threshold() && pause.is_terminated() {
            if budget.is_terminated() {
                budget.set(sleep(DISAGREEMENT_BUDGET).fuse());
            }
            pause.set(sleep(next_pause).fuse());
            next_pause = (next_pause * 3 / 2).min(DISAGREEMENT_PAUSE_MAX);
        }
    }
}

#[cfg(test)]
mod tests;
