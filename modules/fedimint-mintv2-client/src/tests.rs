use std::collections::BTreeMap;
use std::time::Duration;

use fedimint_client_module::module::{ClientContext, ClientModule, FinalClientIface};
use fedimint_client_module::sm::ModuleNotifier;
use fedimint_core::Amount;
use fedimint_core::config::FederationId;
use fedimint_core::core::{Account, OperationId};
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::db::{Database, GlobalDBTxAccessToken, IDatabaseTransactionOpsCoreTyped as _};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::module::AmountUnit;
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::runtime::timeout;
use fedimint_core::secp256k1::rand::thread_rng;
use fedimint_core::secp256k1::{Keypair, SECP256K1};
use fedimint_derive_secret::DerivableSecret;
use fedimint_mintv2_common::Denomination;
use fedimint_mintv2_common::config::{FeeConsensus, MintClientConfig};

use crate::client_db::SpendableNoteKey;
use crate::{MAX_CONSOLIDATED_NOTES, MintClientModule, SpendableNote, SpendableNoteUndecoded};

#[test]
fn spendable_note_undecoded_encodes_like_spendable_note() {
    let note = SpendableNote {
        denomination: Denomination(10),
        keypair: Keypair::new(SECP256K1, &mut thread_rng()),
        signature: tbs::Signature(bls12_381::G1Affine::generator()),
    };

    let bytes = note.consensus_encode_to_vec();

    let undecoded =
        SpendableNoteUndecoded::consensus_decode_whole(&bytes, &ModuleDecoderRegistry::default())
            .expect("A spendable note decodes as an undecoded one");

    assert_eq!(undecoded.consensus_encode_to_vec(), bytes);
    assert_eq!(SpendableNoteUndecoded::from(note.clone()), undecoded);
    assert_eq!(undecoded.decode().expect("The signature is valid"), note);
}

fn mint_client(
    module_db: Database,
    access_token: GlobalDBTxAccessToken,
    tweak_receiver: async_channel::Receiver<[u8; 16]>,
) -> MintClientModule {
    let client = FinalClientIface::default();
    MintClientModule {
        federation_id: FederationId::dummy(),
        cfg: MintClientConfig {
            tbs_agg_pks: BTreeMap::new(),
            tbs_pks: BTreeMap::new(),
            fee_consensus: FeeConsensus::new(100).unwrap(),
            amount_unit: AmountUnit::BITCOIN,
        },
        root_secret: DerivableSecret::new_root(&[0; 32], &[0; 8]),
        notifier: ModuleNotifier::new(tokio::sync::broadcast::channel(1).0, 0, client.clone()),
        client_ctx: ClientContext::new(client, 0, access_token, module_db),
        balance_update_sender: tokio::sync::watch::channel(()).0,
        tweak_receiver,
    }
}

/// A mint with default fees whose wallet holds `count` notes of each
/// `denomination`.
async fn mint_with_notes(notes: &[(u8, usize)]) -> (MintClientModule, Database) {
    let db: Database = MemDatabase::new().into();
    let (module_db, access_token) = db.with_prefix_module_id(0);
    let (_tweak_sender, tweak_receiver) = async_channel::bounded(1);
    let mut mint = mint_client(module_db.clone(), access_token, tweak_receiver);
    mint.cfg.fee_consensus = FeeConsensus::new(0).unwrap();

    let mut dbtx = module_db.begin_transaction().await;
    for (denomination, count) in notes {
        for _ in 0..*count {
            let note = SpendableNote {
                denomination: Denomination(*denomination),
                keypair: Keypair::new(SECP256K1, &mut thread_rng()),
                signature: tbs::Signature(bls12_381::G1Affine::generator()),
            };
            dbtx.insert_new_entry(&SpendableNoteKey(Account::Primary, note.into()), &())
                .await;
        }
    }
    dbtx.commit_tx().await;

    (mint, module_db)
}

#[tokio::test]
async fn surplus_notes_are_consolidated_over_several_transactions() {
    let (mint, db) = mint_with_notes(&[(9, 300), (10, 300)]).await;
    let mut dbtx = db.begin_transaction_nc().await;

    let notes = mint
        .select_funding_input(&mut dbtx, Account::Primary, Amount::ZERO)
        .await
        .unwrap();

    assert_eq!(notes.len(), MAX_CONSOLIDATED_NOTES);
    // The largest go first.
    assert!(
        notes
            .iter()
            .all(|note| note.denomination == Denomination(10))
    );
}

#[tokio::test]
async fn large_note_funds_a_transaction_before_small_surplus_notes() {
    let (mint, db) = mint_with_notes(&[(9, 300), (30, 1)]).await;
    let mut dbtx = db.begin_transaction_nc().await;

    // The one large note covers this.
    let notes = mint
        .select_funding_input(&mut dbtx, Account::Primary, Amount::from_sats(1_000))
        .await
        .unwrap();
    assert_eq!(notes.len(), MAX_CONSOLIDATED_NOTES + 1);

    // They are still there for a transaction that needs the whole balance.
    let balance = mint
        .get_balance(&mut dbtx, AmountUnit::BITCOIN, Account::Primary)
        .await;
    let fees = (0..300)
        .map(|_| Denomination(9))
        .chain([Denomination(30)])
        .map(|d| mint.cfg.fee_consensus.fee(d.amount()))
        .sum::<Amount>();
    let spendable = balance - fees;
    let notes = mint
        .select_funding_input(&mut dbtx, Account::Primary, spendable)
        .await
        .unwrap();
    assert_eq!(notes.len(), 301);
    assert!(
        mint.select_funding_input(
            &mut dbtx,
            Account::Primary,
            spendable + Amount::from_msats(1)
        )
        .await
        .is_none()
    );
}

/// Surplus notes over the limit still go before smaller notes, so that a large
/// payment does not need more inputs than fit into a transaction.
#[tokio::test]
async fn large_surplus_notes_fund_a_transaction_before_small_notes() {
    let notes = (9..20)
        .map(|d| (d, 6))
        .chain([(20, 300)])
        .collect::<Vec<_>>();
    let (mint, db) = mint_with_notes(&notes).await;
    let mut dbtx = db.begin_transaction_nc().await;

    let notes = mint
        .select_funding_input(&mut dbtx, Account::Primary, Amount::from_sats(300_000))
        .await
        .unwrap();

    assert_eq!(notes.len(), 287);
    assert!(
        notes
            .iter()
            .all(|note| note.denomination == Denomination(20))
    );
}

/// A note that rebalancing adds has to pay its own input fee, even if the rest
/// of the transaction leaves nothing over to pay it with.
#[tokio::test]
async fn rebalancing_covers_the_fee_of_the_notes_it_adds() {
    let (mint, db) = mint_with_notes(&[(9, 104), (19, 1)]).await;

    let fee = |d: Denomination| mint.cfg.fee_consensus.fee(d.amount()).msats;

    let missing = (10..19)
        .map(Denomination)
        .map(|d| 3 * (d.amount().msats + fee(d)))
        .sum::<u64>();
    let consolidated =
        MAX_CONSOLIDATED_NOTES as u64 * (Denomination(9).amount().msats - fee(Denomination(9)));
    let exact = missing - consolidated - Denomination(19).amount().msats;

    for input_amount in exact - 200..=exact + 200 {
        let mut dbtx = db.begin_transaction_nc().await;
        dbtx.ignore_uncommitted();
        let (inputs, outputs) = mint
            .select_inputs_and_change(
                &mut dbtx,
                AmountUnit::BITCOIN,
                Amount::from_msats(input_amount),
                Amount::ZERO,
                Account::Primary,
            )
            .await
            .unwrap();
        let input = input_amount
            + inputs
                .iter()
                .map(|note| note.amount().msats - fee(note.denomination))
                .sum::<u64>();
        let output = outputs
            .iter()
            .map(|d| d.amount().msats + fee(*d))
            .sum::<u64>();
        assert!(output <= input, "{output} > {input}");
    }
}

#[tokio::test]
async fn fee_quote_does_not_wait_for_change_tweaks() {
    let db: Database = MemDatabase::new().into();
    let (module_db, access_token) = db.with_prefix_module_id(0);
    // Keep the sender alive so missing tweaks remain pending.
    let (_tweak_sender, tweak_receiver) = async_channel::bounded(1);
    let mint = mint_client(module_db.clone(), access_token, tweak_receiver);
    let mut dbtx = module_db.begin_transaction_nc().await;
    let quote = timeout(
        Duration::from_secs(1),
        mint.quote_final_inputs_and_outputs(
            &mut dbtx.to_ref_nc(),
            OperationId::new_random(),
            AmountUnit::BITCOIN,
            Amount::from_sats(1_000),
            Amount::ZERO,
            Account::Primary,
        ),
    )
    .await
    .expect("a quote must not wait for cryptographic change tweaks")
    .unwrap();

    assert!(quote.output_amount.get_bitcoin() > Amount::ZERO);
    assert!(quote.output_fee.get_bitcoin() > Amount::ZERO);
    assert_eq!(mint.tweak_receiver.len(), 0);
    dbtx.ignore_uncommitted();
}
