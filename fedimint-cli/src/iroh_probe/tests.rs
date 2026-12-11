use fedimint_connectors::iroh::probe::IrohStack;
use fedimint_core::util::SafeUrl;

use super::{IrohProbeStack, Percentiles, stacks_for};

fn url(url: &str) -> SafeUrl {
    SafeUrl::parse(url).expect("valid url")
}

#[test]
fn next_only_identity_is_never_probed_over_stable() {
    let legacy = url("iroh://abababababababababababababababababababababababababababababababab");
    let next_only =
        url("iroh://abababababababababababababababababababababababababababababababab/v1");

    assert_eq!(
        stacks_for(&legacy, IrohProbeStack::Both),
        vec![IrohStack::Stable, IrohStack::Next]
    );
    assert_eq!(
        stacks_for(&next_only, IrohProbeStack::Both),
        vec![IrohStack::Next]
    );
    assert!(stacks_for(&next_only, IrohProbeStack::Stable).is_empty());
}

#[test]
fn percentiles_of_no_samples_are_absent() {
    assert!(Percentiles::new(Vec::new()).is_none());

    let percentiles = Percentiles::new(vec![30, 10, 20]).expect("has samples");
    assert_eq!(
        (percentiles.min, percentiles.median, percentiles.max),
        (10, 20, 30)
    );
}
