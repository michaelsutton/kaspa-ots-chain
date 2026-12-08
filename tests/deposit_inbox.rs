//! Regenerate the two-stage payment measurements with
//! `cargo test --test deposit_inbox ordinary_send_and_sponsored_sweep -- --nocapture`.

use std::{error::Error, path::Path, sync::OnceLock};

use argent_runtime::{Artifact, EntryCall, InputSigScript, TxBuilder, TxContext, args, state};
use kaspa_addresses::{Address, Prefix, Version};
use kaspa_consensus_core::{
    Hash,
    config::params::MAINNET_PARAMS,
    hashing::{sighash::SigHashReusedValuesUnsync, sighash_type::SIG_HASH_ALL},
    mass::{MassCalculator, transaction_estimated_serialized_size},
    sign::sign_input,
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{
        CovenantBinding, PopulatedTransaction, ScriptPublicKey, Transaction, TransactionInput,
        TransactionOutpoint, TransactionOutput, UtxoEntry,
    },
};
use kaspa_ots_chain::{
    advanced::{Mode, Pay},
    advanced_genesis::verify_vault_genesis,
    deposit_inbox::{Coin, DepositBuilder, Sweep, deposit_address, deposit_builder},
    ots::{SigningKey, VaultSalt, Word, link},
    receive_target::ReceiveTarget,
};
use kaspa_txscript::{
    EngineCtx, EngineFlags, TxScriptEngine, caches::Cache, covenants::CovenantsContext,
    parse_script, pay_to_address_script, pay_to_script_hash_script, script_class::ScriptClass,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const KAS: u64 = 100_000_000;
const FEE: u64 = 5_000_000;
const INITIAL: u64 = 100 * KAS;
const VAULT_SALT: VaultSalt = [0x4c; 16];

fn builder() -> Result<DepositBuilder<'static>> {
    static ARTIFACTS: OnceLock<(Artifact, Artifact)> = OnceLock::new();
    let (vault, inbox) = ARTIFACTS.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let tmp = tempfile::tempdir().unwrap();
        let compile = |name: &str| {
            argent::build_file(
                root.join("contracts").join(format!("{name}.ag")),
                tmp.path().join(name),
            )
            .unwrap()
        };
        let vault = compile("receive_vault");
        let inbox = compile("deposit_inbox");
        let snapshot =
            std::fs::read_to_string(root.join("contracts/generated/deposit/Inbox.sil")).unwrap();
        let generated =
            std::fs::read_to_string(tmp.path().join("deposit_inbox/sil/Inbox.sil")).unwrap();
        assert_eq!(
            generated.replace("\r\n", "\n"),
            snapshot.replace("\r\n", "\n")
        );
        (vault, inbox)
    });
    deposit_builder(vault, inbox)
}

fn ordinary_spk() -> ScriptPublicKey {
    let pk =
        hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
    pay_to_address_script(&Address::new(Prefix::Testnet, Version::PubKey, &pk))
}

fn ordinary_coin(tag: u8, amount: u64) -> Coin {
    Coin {
        outpoint: TransactionOutpoint::new(Hash::from_bytes([tag; 32]), 0),
        utxo: UtxoEntry::new(amount, ordinary_spk(), 1, false, None),
    }
}

// Public fixture key used exclusively with synthetic UTXOs.
fn unlock() -> InputSigScript<'static> {
    InputSigScript::with_transaction(|tx, index| {
        sign_input(&tx.as_verifiable(), index, &fixture_secret(), SIG_HASH_ALL)
    })
}

fn fixture_secret() -> [u8; 32] {
    let mut key = [0; 32];
    key[31] = 1;
    key
}

fn coin_from_output(tx: &Transaction, index: usize) -> Coin {
    let output = &tx.outputs[index];
    Coin {
        outpoint: TransactionOutpoint::new(tx.id(), index as u32),
        utxo: UtxoEntry::new(
            output.value,
            output.script_public_key.clone(),
            1,
            false,
            output.covenant.map(|b| b.covenant_id),
        ),
    }
}

fn vm(tx: &Transaction, entries: &[UtxoEntry], index: usize) -> Result<u64> {
    let populated = PopulatedTransaction::new(tx, entries.to_vec());
    let covenants = CovenantsContext::from_tx(&populated)?;
    let cache = Cache::new(0);
    let reused = SigHashReusedValuesUnsync::new();
    let input = &tx.inputs[index];
    let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
        &populated,
        input,
        index,
        &entries[index],
        EngineCtx::new(&cache)
            .with_reused(&reused)
            .with_covenants_ctx(&covenants),
        EngineFlags::default(),
        input.compute_commit.allowed_script_units(),
    );
    vm.execute()?;
    Ok(vm.used_script_units().0)
}

fn finalized(mut tx: Transaction, entries: &[UtxoEntry]) -> Result<Transaction> {
    let calculator = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
    let masses = calculator
        .calc_contextual_masses(&PopulatedTransaction::new(&tx, entries.to_vec()))
        .unwrap();
    tx.set_storage_mass(masses.storage_mass);
    tx.finalize();
    for i in 0..entries.len() {
        vm(&tx, entries, i)?;
    }
    Ok(tx)
}

fn genesis(builder: &TxBuilder, guard: Word, funding_tag: u8) -> Result<(ReceiveTarget, Coin)> {
    let funding = ordinary_coin(funding_tag, INITIAL + FEE);
    let context = TxContext::new()
        .input(funding.outpoint, funding.utxo.clone(), unlock(), 0)
        .actor_genesis_output(
            0,
            "launch::receive_vault",
            "Vault",
            state! { guard: guard, vault_salt: VAULT_SALT, min_receive: KAS as i64 },
            INITIAL,
        );
    let tx = finalized(builder.build(&context)?, &[funding.utxo])?;
    let verified = verify_vault_genesis(&tx, builder, guard, VAULT_SALT, KAS)?;
    Ok((
        ReceiveTarget {
            covenant_id: verified.covenant_id,
            guard,
            vault_salt: VAULT_SALT,
            min_receive: KAS,
        },
        Coin {
            outpoint: verified.outpoint,
            utxo: verified.utxo,
        },
    ))
}

// This sender consumes just an address and one ordinary coin. It never reads
// a Vault outpoint, state, redeem-script preimage, or witness.
fn ordinary_send(address: &Address, coin: &Coin, amount: u64) -> Result<Transaction> {
    assert_eq!(address.version, Version::ScriptHash);
    let parsed = Address::try_from(address.to_string())?;
    let mut tx = Transaction::new(
        0,
        vec![TransactionInput::new(coin.outpoint, vec![], 0, 1)],
        vec![
            TransactionOutput::new(amount, pay_to_address_script(&parsed)),
            TransactionOutput::new(
                coin.utxo.amount - amount - FEE,
                coin.utxo.script_public_key.clone(),
            ),
        ],
        0,
        SUBNETWORK_ID_NATIVE,
        0,
        vec![],
    );
    let populated = PopulatedTransaction::new(&tx, vec![coin.utxo.clone()]);
    tx.inputs[0].signature_script = sign_input(&populated, 0, &fixture_secret(), SIG_HASH_ALL);
    finalized(tx, std::slice::from_ref(&coin.utxo))
}

fn fixture(builder: &TxBuilder, amount: u64) -> Result<(Transaction, Sweep)> {
    let key = SigningKey::from_seed([0x31; 32]);
    let guard = link(VAULT_SALT, [0x32; 32], key.public_key());
    let (target, vault) = genesis(builder, guard, 0x11)?;
    let address = deposit_address(builder, target.covenant_id, Prefix::Testnet)?;
    let sender = ordinary_coin(0x21, amount + 2 * KAS);
    let payment = ordinary_send(&address, &sender, amount)?;
    let deposit = coin_from_output(&payment, 0);
    assert!(deposit.utxo.covenant_id.is_none());
    let sweep = Sweep {
        target,
        deposit,
        vault,
        sponsor: ordinary_coin(0x41, 10 * KAS),
        fee: FEE,
        top_up: 0,
    };
    Ok((payment, sweep))
}

fn entries(sweep: &Sweep) -> Vec<UtxoEntry> {
    vec![
        sweep.deposit.utxo.clone(),
        sweep.vault.utxo.clone(),
        sweep.sponsor.utxo.clone(),
    ]
}

fn report(label: &str, tx: &Transaction, entries: &[UtxoEntry]) -> Result<()> {
    let calc = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
    let masses = calc.calc_non_contextual_masses(tx);
    let storage = calc
        .calc_contextual_masses(&PopulatedTransaction::new(tx, entries.to_vec()))
        .unwrap()
        .storage_mass;
    assert_eq!(storage, tx.storage_mass());
    let limits = MAINNET_PARAMS.block_mass_limits;
    let relay_floor = masses.normalized_max(&limits.cofactors()) * 100;
    let fee = entries.iter().map(|e| e.amount).sum::<u64>()
        - tx.outputs.iter().map(|o| o.value).sum::<u64>();
    assert_eq!(fee, FEE);
    assert!(fee >= relay_floor);
    let capacity = [
        (limits.compute, masses.compute_mass),
        (limits.transient, masses.transient_mass),
        (limits.storage, storage),
    ]
    .into_iter()
    .filter_map(|(limit, used)| limit.checked_div(used))
    .min()
    .unwrap();
    let mut redeem_lengths = vec![];
    for (i, spent) in entries.iter().enumerate() {
        if ScriptClass::from_script(&spent.script_public_key) == ScriptClass::ScriptHash {
            let op = parse_script::<PopulatedTransaction<'_>, SigHashReusedValuesUnsync>(
                &tx.inputs[i].signature_script,
            )
            .last()
            .ok_or("missing redeem script")??;
            let redeem = op.get_data();
            assert_eq!(pay_to_script_hash_script(redeem), spent.script_public_key);
            redeem_lengths.push(redeem.len());
        } else {
            redeem_lengths.push(0);
        }
    }
    let lengths: Vec<_> = tx.inputs.iter().map(|i| i.signature_script.len()).collect();
    let units = (0..entries.len())
        .map(|i| vm(tx, entries, i))
        .collect::<Result<Vec<_>>>()?;
    println!(
        "{label} estimated_tx_bytes={} script_bytes={lengths:?} live_redeem={redeem_lengths:?} units={units:?} compute={} transient={} storage={storage} mass_only_capacity={capacity} relay_floor_sompi={relay_floor}",
        transaction_estimated_serialized_size(tx),
        masses.compute_mass,
        masses.transient_mass
    );
    Ok(())
}

#[test]
fn ordinary_send_and_sponsored_sweep() -> Result<()> {
    let builder = builder()?;
    let (payment, sweep) = fixture(&builder, 5 * KAS)?;
    assert_eq!(payment.version, 0);
    assert!(payment.outputs.iter().all(|o| o.covenant.is_none()));
    let mover = sweep.build(&builder, &MAINNET_PARAMS, unlock())?;
    assert_eq!(mover.version, 1);
    assert_eq!(
        mover.inputs[0].previous_outpoint,
        TransactionOutpoint::new(payment.id(), 0)
    );
    assert_eq!(mover.inputs[1].previous_outpoint, sweep.vault.outpoint);
    assert_eq!(mover.outputs[0].value, INITIAL + 5 * KAS);
    assert_eq!(
        mover.outputs[0].covenant,
        Some(CovenantBinding::new(1, sweep.target.covenant_id))
    );
    assert_eq!(
        mover.outputs[0].script_public_key,
        sweep.vault.utxo.script_public_key
    );
    assert_eq!(mover.outputs[1].value, sweep.sponsor.utxo.amount - FEE);
    assert!(mover.outputs[1].covenant.is_none());
    report(
        "Ordinary sender payment",
        &payment,
        &[ordinary_coin(0x21, 7 * KAS).utxo],
    )?;
    report("Full deposit sweep", &mover, &entries(&sweep))?;
    Ok(())
}

#[test]
fn typed_inbox_deposit_matches_the_ordinary_address_and_sweeps() -> Result<()> {
    let builder = builder()?;
    let amount = 5 * KAS;
    let (ordinary, mut sweep) = fixture(&builder, amount)?;
    let payer = ordinary_coin(0x22, amount + FEE);
    let context = TxContext::new()
        .input(payer.outpoint, payer.utxo.clone(), unlock(), 0)
        .unbound_actor_output(
            "deposit_inbox::Inbox",
            state! { vault_id: sweep.target.covenant_id.as_bytes() },
            amount,
        );
    let typed = finalized(builder.build(&context)?, &[payer.utxo])?;
    assert_eq!(typed.outputs[0], ordinary.outputs[0]);
    assert!(typed.outputs[0].covenant.is_none());

    sweep.deposit = coin_from_output(&typed, 0);
    let swept = sweep.build(&builder, &MAINNET_PARAMS, unlock())?;
    assert_eq!(swept.inputs[0].previous_outpoint, sweep.deposit.outpoint);
    assert_eq!(swept.outputs[0].value, INITIAL + amount);
    Ok(())
}

// Measure script authorization even if an edited transaction would also
// invalidate an ordinary SIGHASH_ALL or require a larger execution budget.
fn accepts(tx: &Transaction, entries: &[UtxoEntry], index: usize) -> bool {
    argent_runtime::execute_input_with_covenants(tx, entries.to_vec(), index).is_ok()
}

#[test]
fn dust_supplement_and_separate_inbox_and_receiver_checks() -> Result<()> {
    let builder = builder()?;
    let (_, mut sweep) = fixture(&builder, KAS / 5)?;
    assert!(sweep.build(&builder, &MAINNET_PARAMS, unlock()).is_err());
    sweep.top_up = 4 * KAS / 5;
    let tx = sweep.build(&builder, &MAINNET_PARAMS, unlock())?;
    let entries = entries(&sweep);
    assert_eq!(tx.outputs[0].value, INITIAL + KAS);
    assert_eq!(
        tx.outputs[1].value,
        sweep.sponsor.utxo.amount - sweep.top_up - FEE
    );
    for i in 0..3 {
        vm(&tx, &entries, i)?;
    }

    // The whole deposit is credited, but the recipient is one sompi short of
    // its own minimum. The inbox succeeds and the Vault rejects independently.
    let mut below_minimum = tx.clone();
    below_minimum.outputs[0].value -= 1;
    below_minimum.outputs[1].value += 1;
    assert!(accepts(&below_minimum, &entries, 0));
    assert!(!accepts(&below_minimum, &entries, 1));

    // Even a positive sponsor supplement that is one sompi too small fails.
    sweep.top_up -= 1;
    assert!(sweep.build(&builder, &MAINNET_PARAMS, unlock()).is_err());
    sweep.top_up = sweep.sponsor.utxo.amount;
    assert!(sweep.build(&builder, &MAINNET_PARAMS, unlock()).is_err());
    Ok(())
}

#[test]
fn inbox_rejects_a_short_credit_wrong_recipient_or_changed_script() -> Result<()> {
    let builder = builder()?;
    let (_, sweep) = fixture(&builder, 5 * KAS)?;
    let tx = sweep.build(&builder, &MAINNET_PARAMS, unlock())?;
    let entries = entries(&sweep);
    let mut short = tx.clone();
    short.outputs[0].value -= 1;
    short.outputs[1].value += 1;
    assert!(
        accepts(&short, &entries, 1),
        "Vault minimum alone allows this deposit"
    );
    assert!(
        !accepts(&short, &entries, 0),
        "Inbox requires every deposited sompi"
    );

    // Another genuinely established Vault may have an identical locking
    // script to the real recipient; it still has a different covenant ID.
    let (other_id, other) = genesis(&builder, sweep.target.guard, 0x12)?;
    assert_ne!(sweep.target.covenant_id, other_id.covenant_id);
    assert_eq!(
        sweep.vault.utxo.script_public_key,
        other.utxo.script_public_key
    );
    let address = deposit_address(&builder, sweep.target.covenant_id, Prefix::Testnet)?;
    assert_ne!(
        address,
        deposit_address(&builder, other_id.covenant_id, Prefix::Testnet)?
    );
    let mut swapped = tx.clone();
    swapped.inputs[1].previous_outpoint = other.outpoint;
    swapped.outputs[0].covenant = Some(CovenantBinding::new(1, other_id.covenant_id));
    let mut other_entries = entries.clone();
    other_entries[1] = other.utxo;
    assert!(accepts(&swapped, &other_entries, 1));
    assert!(!accepts(&swapped, &other_entries, 0));
    let mut bound_inbox = entries.clone();
    bound_inbox[0].covenant_id = Some(other_id.covenant_id);
    assert!(!accepts(&tx, &bound_inbox, 0));

    let mut stolen = tx.clone();
    stolen.outputs[0].script_public_key = ordinary_spk();
    assert!(!accepts(&stolen, &entries, 0));
    let mut split = tx.clone();
    split.outputs[1].covenant = split.outputs[0].covenant;
    assert!(!accepts(&split, &entries, 0));
    let mut removed = tx;
    removed.outputs[0].covenant = None;
    assert!(!accepts(&removed, &entries, 0));
    Ok(())
}

#[test]
fn a_same_id_receipt_cannot_continue_and_the_vault_pair_keeps_its_position() -> Result<()> {
    let builder = builder()?;
    let (_, sweep) = fixture(&builder, 5 * KAS)?;
    let tx = sweep.build(&builder, &MAINNET_PARAMS, unlock())?;
    let spent = entries(&sweep);

    // Preserve the ID, identical input/output SPKs and full credit. The inbox
    // relies on the pinned, verified family here. A genuine Receipt in this
    // family must settle to ordinary KAS; it cannot become a live vault.
    let payee = ordinary_spk();
    let spk_bytes = [payee.version().to_be_bytes().as_slice(), payee.script()].concat();
    let receipt_state = state! { destination_hash: *blake3::hash(&spk_bytes).as_bytes() };
    let receipt = builder.covenant_utxo(
        "Receipt",
        receipt_state.clone(),
        sweep.vault.utxo.amount,
        1,
        false,
        Some(sweep.target.covenant_id),
    )?;
    let receipt_claim = TxContext::new()
        .actor_input(
            "Receipt",
            receipt_state,
            "claim",
            sweep.vault.outpoint,
            receipt.clone(),
            0,
        )
        .output(payee, None, receipt.amount);
    let claim = finalized(
        builder.build(&receipt_claim)?,
        std::slice::from_ref(&receipt),
    )?;
    let mut wrong_actor = tx.clone();
    wrong_actor.inputs[1].signature_script = claim.inputs[0].signature_script.clone();
    wrong_actor.outputs[0].script_public_key = receipt.script_public_key.clone();
    let mut wrong_entries = spent.clone();
    wrong_entries[1] = receipt;
    assert!(!accepts(&wrong_actor, &wrong_entries, 1));

    // An actual Vault's successor must preserve its complete locking script.
    for (guard, min_receive) in [([0x52; 32], KAS), (sweep.target.guard, 2 * KAS)] {
        let mut altered = tx.clone();
        altered.outputs[0].script_public_key = builder
            .genesis_output(
                "Vault",
                state! { guard: guard, vault_salt: VAULT_SALT, min_receive: min_receive as i64 },
                tx.outputs[0].value,
            )?
            .script_public_key;
        assert!(!accepts(&altered, &spent, 0));
    }

    // The genuine recipient still succeeds at input 2. The independent
    // input-1 pairing check keeps the Inbox from authorizing this layout.
    let mut shuffled = tx.clone();
    shuffled.inputs.swap(1, 2);
    shuffled.outputs[0].covenant = Some(CovenantBinding::new(2, sweep.target.covenant_id));
    let mut shuffled_entries = spent;
    shuffled_entries.swap(1, 2);
    assert!(accepts(&shuffled, &shuffled_entries, 2));
    assert!(!accepts(&shuffled, &shuffled_entries, 0));
    Ok(())
}

#[test]
fn two_deposits_cannot_use_one_credit_but_both_can_be_swept_in_sequence() -> Result<()> {
    let builder = builder()?;
    let (_, mut sweep) = fixture(&builder, 5 * KAS)?;
    let tx = sweep.build(&builder, &MAINNET_PARAMS, unlock())?;
    let address = deposit_address(&builder, sweep.target.covenant_id, Prefix::Testnet)?;
    let second = ordinary_send(&address, &ordinary_coin(0x22, 7 * KAS), 5 * KAS)?;
    let second_deposit = coin_from_output(&second, 0);
    let mut dishonest = tx.clone();
    dishonest.inputs[2] = dishonest.inputs[0].clone();
    dishonest.inputs[2].previous_outpoint = second_deposit.outpoint;
    dishonest.outputs[1].value = second_deposit.utxo.amount - FEE;
    let mut two_deposits = entries(&sweep);
    two_deposits[2] = second_deposit.utxo.clone();
    assert!(
        accepts(&dishonest, &two_deposits, 1),
        "recipient independently gained 5 KAS"
    );
    assert!(
        !accepts(&dishonest, &two_deposits, 2),
        "second inbox cannot claim the same credit"
    );

    sweep.deposit = second_deposit;
    sweep.sponsor = ordinary_coin(0x42, 10 * KAS);
    let competing = sweep.build(&builder, &MAINNET_PARAMS, unlock())?;
    assert_eq!(
        competing.inputs[1].previous_outpoint,
        tx.inputs[1].previous_outpoint
    );
    assert_ne!(
        competing.inputs[2].previous_outpoint,
        tx.inputs[2].previous_outpoint
    );
    sweep.vault = coin_from_output(&tx, 0);
    let rebased = sweep.build(&builder, &MAINNET_PARAMS, unlock())?;
    assert_ne!(
        rebased.inputs[1].previous_outpoint,
        competing.inputs[1].previous_outpoint
    );
    assert_eq!(rebased.outputs[0].value, INITIAL + 10 * KAS);
    assert_eq!(
        rebased.outputs[0].script_public_key,
        tx.outputs[0].script_public_key
    );
    for i in 0..3 {
        vm(&rebased, &entries(&sweep), i)?;
    }
    Ok(())
}

#[test]
fn pending_inbox_payment_follows_actual_owner_rotation() -> Result<()> {
    let builder = builder()?;
    let (payment, mut sweep) = fixture(&builder, 5 * KAS)?;
    let original_address = deposit_address(&builder, sweep.target.covenant_id, Prefix::Testnet)?;
    let payee = ordinary_spk();
    let pay = Pay {
        covenant_id: sweep.target.covenant_id.as_bytes(),
        guard: sweep.target.guard,
        previous: [0x32; 32],
        min_receive: KAS,
        payment: 2 * KAS,
        allowance: FEE,
        mode: Mode::Direct,
        destination: [payee.version().to_be_bytes().as_slice(), payee.script()].concat(),
    };
    let sig = SigningKey::from_seed([0x31; 32]).sign_v2(&pay.transcript()?);
    let call = EntryCall::new("pay").args(args![
        pay.previous,
        pay.allowance as i64,
        pay.mode as i64,
        pay.destination.clone(),
        sig.sig_salt,
        sig.proof
    ]);
    let context = TxContext::new()
        .actor_input(
            "Vault",
            state! { guard: pay.guard, vault_salt: VAULT_SALT, min_receive: KAS as i64 },
            call,
            sweep.vault.outpoint,
            sweep.vault.utxo.clone(),
            0,
        )
        .actor_output(
            "Vault",
            state! { guard: pay.previous, vault_salt: VAULT_SALT, min_receive: KAS as i64 },
            CovenantBinding::new(0, sweep.target.covenant_id),
            INITIAL - pay.payment - FEE,
        )
        .output(payee, None, pay.payment);
    let outgoing = finalized(
        builder.build(&context)?,
        std::slice::from_ref(&sweep.vault.utxo),
    )?;
    assert_ne!(
        outgoing.outputs[0].script_public_key,
        sweep.vault.utxo.script_public_key
    );
    sweep.vault = coin_from_output(&outgoing, 0);
    assert!(
        sweep.build(&builder, &MAINNET_PARAMS, unlock()).is_err(),
        "old descriptor must not authorize this sweep"
    );
    sweep.target.guard = pay.previous;
    let moved = sweep.build(&builder, &MAINNET_PARAMS, unlock())?;
    assert_eq!(
        moved.inputs[0].previous_outpoint.transaction_id,
        payment.id()
    );
    assert_eq!(
        moved.inputs[1].previous_outpoint.transaction_id,
        outgoing.id()
    );
    assert_eq!(moved.outputs[0].value, INITIAL - 2 * KAS - FEE + 5 * KAS);
    assert_eq!(
        moved.outputs[0].script_public_key,
        outgoing.outputs[0].script_public_key
    );
    assert_eq!(
        original_address,
        deposit_address(&builder, sweep.target.covenant_id, Prefix::Testnet)?
    );
    for i in 0..3 {
        vm(&moved, &entries(&sweep), i)?;
    }
    Ok(())
}
