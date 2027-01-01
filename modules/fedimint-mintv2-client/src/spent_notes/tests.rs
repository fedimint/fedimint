use std::collections::BTreeMap;

use fedimint_core::Amount;
use fedimint_core::core::Account;
use fedimint_core::secp256k1::rand::thread_rng;
use fedimint_core::secp256k1::{Keypair, SECP256K1};
use fedimint_mintv2_common::{Denomination, RecoveryItem};

use super::{SpentNotesScan, nonce_hash};
use crate::SpendableNoteUndecoded;
use crate::client_db::SpendableNoteKey;

fn note() -> SpendableNoteUndecoded {
    SpendableNoteUndecoded {
        denomination: Denomination(10),
        keypair: Keypair::new(SECP256K1, &mut thread_rng()),
        signature: [0; 48],
    }
}

fn spend(note: &SpendableNoteUndecoded) -> RecoveryItem {
    RecoveryItem::Input {
        nonce_hash: nonce_hash(&note.keypair),
    }
}

fn scan(held: &[SpendableNoteUndecoded], issuing: &[SpendableNoteUndecoded]) -> SpentNotesScan {
    SpentNotesScan {
        held: held
            .iter()
            .map(|note| {
                (
                    nonce_hash(&note.keypair),
                    SpendableNoteKey(Account::Primary, *note),
                )
            })
            .collect(),
        issuing: issuing
            .iter()
            .map(|note| (nonce_hash(&note.keypair), note.amount()))
            .collect::<BTreeMap<_, _>>(),
        keep_cursor: !issuing.is_empty(),
        next_index: 100,
        still_issuing: Amount::ZERO,
    }
}

#[test]
fn only_inputs_spend_a_note() {
    let (held, other) = (note(), note());
    let mut scan = scan(&[held], &[]);

    let output = RecoveryItem::Output {
        denomination: held.denomination,
        nonce_hash: nonce_hash(&held.keypair),
        tweak: [0; 16],
    };

    assert!(scan.process(&[output, spend(&other)]).is_empty());
    assert_eq!(scan.cursor(), Some(102));

    let spent = scan.process(&[spend(&held)]);

    assert_eq!(spent.len(), 1);
    assert_eq!(spent[0].1, held);
    assert_eq!(scan.cursor(), Some(103));
    assert_eq!(scan.still_issuing, Amount::ZERO);
}

#[test]
fn cursor_does_not_depend_on_which_note_still_being_issued_is_spent() {
    let (held, issuing_a, issuing_b, unspent) = (note(), note(), note(), note());
    let slices = [
        [spend(&note()), spend(&issuing_a)],
        [spend(&held), spend(&issuing_b)],
    ];

    let mut first = scan(&[held], &[issuing_a, issuing_b, unspent]);

    // Notes in the wallet are removed nevertheless
    assert!(first.process(&slices[0]).is_empty());
    assert_eq!(first.cursor(), None);
    assert_eq!(first.process(&slices[1]).len(), 1);
    assert_eq!(first.cursor(), None);
    assert_eq!(first.still_issuing, issuing_a.amount() + issuing_b.amount());

    // The guardians must not learn from the next request whether one was spent
    let mut none_spent = scan(&[held], &[unspent]);

    none_spent.process(&slices[0]);
    none_spent.process(&slices[1]);

    assert_eq!(none_spent.cursor(), None);
    assert_eq!(none_spent.still_issuing, Amount::ZERO);

    // The next scan starts at the same index and finds them in the wallet
    let mut second = scan(&[issuing_a, issuing_b, unspent], &[]);

    assert_eq!(second.process(&slices[0]).len(), 1);
    assert_eq!(second.process(&slices[1]).len(), 1);
    assert_eq!(second.cursor(), Some(104));
}
