use std::collections::BTreeMap;
use std::future::pending;
use std::sync::Mutex;
use std::time::Duration;

use assert_matches::assert_matches;
use fedimint_connectors::ServerResult;
use fedimint_connectors::error::ServerError;
use fedimint_core::task::sleep;
use fedimint_core::{NumPeers, PeerId};
use tokio::time::Instant;

use super::{
    DISAGREEMENT_BUDGET, DISAGREEMENT_PAUSE_MIN, QueryStep, QueryStrategy, ThresholdAgreement,
    ThresholdConsensus, threshold_agreement_with_retry,
};

const LATENCY: Duration = Duration::from_millis(20);

fn dead_peer() -> ServerError {
    ServerError::Connection("peer is unreachable".into())
}

#[tokio::test]
async fn threshold_agreement_counts_every_peer() {
    // The case `FilterMapThreshold` gets wrong: peer 0 lags, and the agreement
    // among 1, 2 and 3 only becomes visible once the fourth answer lands. A
    // strategy that stopped at `threshold` responses would have reported a
    // divergence that does not exist.
    let mut agreement = ThresholdAgreement::<u64>::new(NumPeers::from(4));

    assert_matches!(
        agreement.process(PeerId::from(0), 0).await,
        QueryStep::Continue
    );
    assert_matches!(
        agreement.process(PeerId::from(1), 1).await,
        QueryStep::Continue
    );
    assert_matches!(
        agreement.process(PeerId::from(3), 1).await,
        QueryStep::Continue
    );
    assert_matches!(
        agreement.process(PeerId::from(2), 1).await,
        QueryStep::Success(Ok(1))
    );
}

#[tokio::test]
async fn threshold_agreement_reports_divergence_once_every_peer_has_answered() {
    let mut agreement = ThresholdAgreement::<u64>::new(NumPeers::from(4));

    assert_matches!(
        agreement.process(PeerId::from(0), 0).await,
        QueryStep::Continue
    );
    assert_matches!(
        agreement.process(PeerId::from(1), 1).await,
        QueryStep::Continue
    );
    assert_matches!(
        agreement.process(PeerId::from(2), 2).await,
        QueryStep::Continue
    );

    let QueryStep::Success(Err(responses)) = agreement.process(PeerId::from(3), 3).await else {
        panic!("expected a divergence carrying every response");
    };
    assert_eq!(responses.len(), 4);
}

#[tokio::test]
async fn threshold_agreement_does_not_wait_on_a_peer_that_errored() {
    // A failed peer completes the picture just as a response does, so the
    // divergence is reported rather than waiting on an answer that is never
    // coming - the hang this strategy exists to avoid.
    let mut agreement = ThresholdAgreement::<u64>::new(NumPeers::from(4));

    assert_matches!(
        agreement.process(PeerId::from(0), 0).await,
        QueryStep::Continue
    );
    assert_matches!(
        agreement.process(PeerId::from(1), 1).await,
        QueryStep::Continue
    );
    assert_matches!(
        agreement.process(PeerId::from(2), 1).await,
        QueryStep::Continue
    );

    let QueryStep::Success(Err(responses)) = agreement.process_error(PeerId::from(3), &dead_peer())
    else {
        panic!("expected a divergence once every peer has answered");
    };
    assert_eq!(responses.len(), 3);
}

#[tokio::test]
async fn threshold_agreement_defers_to_peer_errors_when_too_few_answered() {
    // Two of four unreachable leaves fewer responses than the threshold. The
    // useful complaint is that peers are down, which the caller reports from
    // its own error accounting, so stay quiet.
    let mut agreement = ThresholdAgreement::<u64>::new(NumPeers::from(4));

    assert_matches!(
        agreement.process(PeerId::from(0), 0).await,
        QueryStep::Continue
    );
    assert_matches!(
        agreement.process(PeerId::from(1), 1).await,
        QueryStep::Continue
    );
    assert_matches!(
        agreement.process_error(PeerId::from(2), &dead_peer()),
        QueryStep::Continue
    );
    assert_matches!(
        agreement.process_error(PeerId::from(3), &dead_peer()),
        QueryStep::Continue
    );
}

#[tokio::test]
async fn test_threshold_consensus() {
    let mut consensus = ThresholdConsensus::<u64>::new(NumPeers::from(4));

    assert_matches!(
        consensus.process(PeerId::from(0), 1).await,
        QueryStep::Continue
    );
    assert_matches!(
        consensus.process(PeerId::from(1), 1).await,
        QueryStep::Continue
    );
    assert_matches!(
        consensus.process(PeerId::from(2), 0).await,
        QueryStep::Retry(..)
    );

    assert_matches!(
        consensus.process(PeerId::from(0), 1).await,
        QueryStep::Continue
    );
    assert_matches!(
        consensus.process(PeerId::from(1), 1).await,
        QueryStep::Continue
    );
    assert_matches!(
        consensus.process(PeerId::from(2), 1).await,
        QueryStep::Success(1)
    );
}

struct Outcome {
    result: Result<Result<u64, BTreeMap<PeerId, u64>>, BTreeMap<PeerId, ServerError>>,
    elapsed: Duration,
    /// How often each peer was asked
    requests: BTreeMap<PeerId, usize>,
}

/// Runs `threshold_agreement_with_retry` against four peers. `reply` gets the
/// peer and how often it was asked before.
async fn ask_four<Fut>(reply: impl Fn(u16, usize) -> Fut) -> Outcome
where
    Fut: Future<Output = ServerResult<u64>>,
{
    // The paused clock of the test runtime, which `fedimint_core::time` ignores
    // nosemgrep: ban-instant-now
    let start = Instant::now();
    let requests = Mutex::new(BTreeMap::new());
    let peers = NumPeers::from(4).peer_ids().collect();
    let result = threshold_agreement_with_retry(&peers, |peer| {
        let asked_before = {
            let mut requests = requests.lock().expect("not poisoned");
            let count = requests.entry(peer).or_insert(0);
            *count += 1;
            *count - 1
        };
        reply(u16::from(peer), asked_before)
    })
    .await;
    Outcome {
        result,
        // nosemgrep: ban-instant-now
        elapsed: Instant::now().duration_since(start),
        requests: requests.into_inner().expect("not poisoned"),
    }
}

async fn after(delay: Duration, reply: ServerResult<u64>) -> ServerResult<u64> {
    sleep(delay).await;
    reply
}

#[tokio::test(start_paused = true)]
async fn agreement_with_retry_asks_once_when_a_threshold_agrees() {
    // Peer 0 answers first and lags. The others settle it without a second
    // request to anyone.
    let outcome =
        ask_four(|peer, _| after(LATENCY * (u32::from(peer) + 1), Ok(u64::from(peer != 0)))).await;

    assert_matches!(outcome.result, Ok(Ok(1)));
    assert_eq!(outcome.elapsed, LATENCY * 4);
    assert!(outcome.requests.values().all(|count| *count == 1));
}

#[tokio::test(start_paused = true)]
async fn agreement_with_retry_settles_a_brief_split() {
    // Peers 2 and 3 have not applied the newest consensus item yet.
    let outcome =
        ask_four(|peer, asked_before| after(LATENCY, Ok(u64::from(peer < 2 || asked_before > 0))))
            .await;

    assert_matches!(outcome.result, Ok(Ok(1)));
    assert_eq!(outcome.elapsed, LATENCY + DISAGREEMENT_PAUSE_MIN + LATENCY);
}

#[tokio::test(start_paused = true)]
async fn agreement_with_retry_counts_an_answer_that_arrives_during_the_pause() {
    let outcome = ask_four(|peer, _| {
        let delay = if peer == 3 { LATENCY * 2 } else { LATENCY };
        after(delay, Ok(u64::from(peer != 0)))
    })
    .await;

    assert_matches!(outcome.result, Ok(Ok(1)));
    assert_eq!(outcome.elapsed, LATENCY * 2);
}

#[tokio::test(start_paused = true)]
async fn agreement_with_retry_does_not_mix_answers_of_different_rounds() {
    // The fee drops from 100 to 80 while peer 3 turns from 80 to 100, and its
    // second answer is the first to arrive. With the two outdated answers it
    // would complete a threshold for 100.
    let outcome = ask_four(|peer, asked_before| match (peer, asked_before) {
        (0 | 1, 0) => after(LATENCY, Ok(100)),
        (3, 1..) => after(LATENCY / 2, Ok(100)),
        _ => after(LATENCY, Ok(80)),
    })
    .await;

    assert_matches!(outcome.result, Ok(Ok(80)));
}

#[tokio::test(start_paused = true)]
async fn agreement_with_retry_ends_on_time_when_the_split_lasts() {
    let outcome = ask_four(|peer, _| after(LATENCY, Ok(u64::from(peer)))).await;

    assert_matches!(outcome.result, Ok(Err(answers)) if answers.len() == 4);
    assert_eq!(outcome.elapsed, LATENCY + DISAGREEMENT_BUDGET);
    assert!(
        outcome
            .requests
            .values()
            .all(|count| (2..10).contains(count))
    );
}

#[tokio::test(start_paused = true)]
async fn agreement_with_retry_does_not_wait_for_a_silent_peer() {
    // Peer 3 never answers, and is not asked twice. The others are a threshold,
    // so their brief split settles without it.
    let outcome = ask_four(async |peer, asked_before| {
        if peer == 3 {
            pending::<()>().await;
        }
        after(LATENCY, Ok(u64::from(peer < 2 || asked_before > 0))).await
    })
    .await;
    assert_matches!(outcome.result, Ok(Ok(1)));
    assert_eq!(outcome.elapsed, LATENCY + DISAGREEMENT_PAUSE_MIN + LATENCY);
    assert_eq!(outcome.requests[&PeerId::from(3)], 1);

    // A split that lasts still ends on time.
    let outcome = ask_four(async |peer, _| {
        if peer == 3 {
            pending::<()>().await;
        }
        after(LATENCY, Ok(u64::from(peer < 2))).await
    })
    .await;
    assert_matches!(outcome.result, Ok(Err(answers)) if answers.len() == 3);
    assert_eq!(outcome.elapsed, LATENCY + DISAGREEMENT_BUDGET);
}

#[tokio::test(start_paused = true)]
async fn agreement_with_retry_lets_a_late_first_answer_settle_the_split() {
    // Peer 2 has fallen behind for good, and peer 3 is slow.
    let late = DISAGREEMENT_BUDGET / 2;
    let outcome = ask_four(|peer, _| {
        let delay = if peer == 3 { late } else { LATENCY };
        after(delay, Ok(u64::from(peer != 2)))
    })
    .await;

    assert_matches!(outcome.result, Ok(Ok(1)));
    // It may arrive before the others have answered in that round.
    assert!((late..=late + LATENCY).contains(&outcome.elapsed));
    assert_eq!(outcome.requests[&PeerId::from(3)], 1);
}

#[tokio::test(start_paused = true)]
async fn agreement_with_retry_goes_on_when_peers_fail_later() {
    // In the second round too few answer for a threshold. The third settles it.
    let outcome = ask_four(|peer, asked_before| {
        let reply = match (peer, asked_before) {
            (0 | 1, 1) => Err(dead_peer()),
            (2 | 3, 0) => Ok(0),
            _ => Ok(1),
        };
        after(LATENCY, reply)
    })
    .await;
    assert_matches!(outcome.result, Ok(Ok(1)));
    assert!(outcome.requests.values().all(|count| *count == 3));

    // If they fail for good, the outcome is the split and not the failures.
    let outcome = ask_four(|peer, asked_before| {
        let reply = if peer < 2 && asked_before > 0 {
            Err(dead_peer())
        } else {
            Ok(u64::from(peer < 2))
        };
        after(LATENCY, reply)
    })
    .await;
    assert_matches!(outcome.result, Ok(Err(answers)) if answers.len() == 4);
    assert_eq!(outcome.elapsed, LATENCY + DISAGREEMENT_BUDGET);
}

#[tokio::test(start_paused = true)]
async fn agreement_with_retry_goes_on_when_a_peer_fails_and_another_is_silent() {
    // In the second round only two of four answer, and peer 3 never does.
    let outcome = ask_four(async |peer, asked_before| {
        let reply = match (peer, asked_before) {
            (3, _) => pending().await,
            (0 | 1, 0) => Ok(100),
            (2, 1) => Err(dead_peer()),
            _ => Ok(80),
        };
        after(LATENCY, reply).await
    })
    .await;

    assert_matches!(outcome.result, Ok(Ok(80)));
    assert_eq!(outcome.requests[&PeerId::from(2)], 3);
    assert_eq!(outcome.requests[&PeerId::from(3)], 1);
}

#[tokio::test(start_paused = true)]
async fn agreement_with_retry_ends_on_time_when_repeated_requests_hang() {
    let outcome = ask_four(async |peer, asked_before| {
        if asked_before > 0 {
            pending::<()>().await;
        }
        after(LATENCY, Ok(u64::from(peer < 2))).await
    })
    .await;

    assert_matches!(outcome.result, Ok(Err(answers)) if answers.len() == 4);
    assert_eq!(outcome.elapsed, LATENCY + DISAGREEMENT_BUDGET);
    assert!(outcome.requests.values().all(|count| *count == 2));
}

#[tokio::test(start_paused = true)]
async fn agreement_with_retry_reports_peer_errors_when_too_few_answered() {
    // Two of four unreachable leaves fewer answers than the threshold. The
    // useful complaint is that peers are down.
    let outcome = ask_four(|peer, _| {
        let reply = if peer < 2 {
            Ok(u64::from(peer))
        } else {
            Err(dead_peer())
        };
        after(LATENCY, reply)
    })
    .await;

    assert_matches!(outcome.result, Err(errors) if errors.len() == 2);
    assert_eq!(outcome.elapsed, LATENCY);
}
