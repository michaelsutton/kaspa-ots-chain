use super::*;
use std::sync::OnceLock;

fn artifact() -> &'static Artifact {
    static APP: OnceLock<Artifact> = OnceLock::new();
    APP.get_or_init(|| compile().expect("compile the receive vault"))
}

#[test]
fn checked_in_vault_and_receipt_match_generated_silverscript() -> Result<()> {
    artifact();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for name in ["Vault.sil", "Receipt.sil"] {
        let built = std::fs::read_to_string(root.join("build/receive-vault/sil").join(name))?;
        let checked_in =
            std::fs::read_to_string(root.join("contracts/generated/receive").join(name))?;
        assert_eq!(
            built.replace("\r\n", "\n"),
            checked_in.replace("\r\n", "\n"),
            "{name}"
        );
    }
    Ok(())
}

// Give mutated inputs the maximum budget so meter exhaustion cannot mask
// an authorization check. Successful fixtures always run with measured budgets.
fn rejects_at(executed: &Executed, index: usize, edit: impl FnOnce(&mut Transaction)) -> bool {
    let mut tx = executed.tx.clone();
    edit(&mut tx);
    tx.inputs[index].compute_commit = kaspa_consensus_core::mass::ComputeBudget(u16::MAX).into();
    Executed::verify_input(&tx, &executed.entries, index).is_err()
}

#[test]
fn receive_rebases_the_same_owner_proof_and_distinct_vaults_can_batch() -> Result<()> {
    scenario(artifact())
}

#[test]
fn sponsor_can_double_the_actual_fee_with_the_identical_vault_witness() -> Result<()> {
    let builder = TxBuilder::new(artifact())?;
    let key = SigningKey::from_seed([0xa1; 32]);
    let next = [0xa2; 32];
    let vault = genesis(&builder, 0xa3, link(next, key.public_key()))?;
    let intent = Intent::sign(
        &vault,
        key,
        next,
        Mode::Direct,
        versioned_spk(&ordinary_spk()),
        0,
    )?;
    let sponsor = Funding::fixture(0xa4, 2_000_000_000);
    let original = build_batch(&builder, &[Leg::payment(&vault, &intent)], Some(&sponsor))?;

    // Spend the exact same two outpoints. The extra fee comes entirely from
    // reducing the sponsor's own change. Its callback signs the new outputs.
    let context = vault.append(sponsor.append(TxContext::new()), intent.call());
    let context = intent.append_outputs(context, &vault, 1)?.output(
        ordinary_spk(),
        None,
        sponsor.entry.amount - 2 * FEE,
    );
    let bumped = Executed::build(&builder, &context, original.entries.clone())?;
    let fee = |p: &Executed| {
        p.entries.iter().map(|e| e.amount).sum::<u64>()
            - p.tx.outputs.iter().map(|o| o.value).sum::<u64>()
    };
    assert_eq!(fee(&original), 50_000_000);
    assert_eq!(fee(&bumped), 100_000_000);
    assert_eq!(original.tx.outputs[..2], bumped.tx.outputs[..2]);
    assert_eq!(
        original.tx.inputs[1].signature_script,
        bumped.tx.inputs[1].signature_script
    );
    assert_ne!(original.tx.id(), bumped.tx.id());
    let old_signature = original.tx.inputs[0].signature_script.clone();
    assert!(
        rejects_at(&bumped, 0, |t| t.inputs[0].signature_script = old_signature),
        "the original sponsor signature must reject the new change amount"
    );
    Ok(())
}

#[test]
fn pending_credit_follows_the_recipient_across_an_owner_key_rotation() -> Result<()> {
    let builder = TxBuilder::new(artifact())?;
    let sender_key = SigningKey::from_seed([0xb1; 32]);
    let sender_next = [0xb2; 32];
    let sender = genesis(&builder, 0xb3, link(sender_next, sender_key.public_key()))?;
    let receiver_key = SigningKey::from_seed([0xb4; 32]);
    let receiver_next = [0xb5; 32];
    let receiver = genesis(
        &builder,
        0xb6,
        link(receiver_next, receiver_key.public_key()),
    )?;

    let credit = Intent::sign(
        &sender,
        sender_key,
        sender_next,
        Mode::Credit,
        receiver.output.covenant_id.as_bytes().to_vec(),
        FEE,
    )?;
    let before = build_batch(&builder, &[Leg::credit(&sender, &credit, &receiver)], None)?;
    let outgoing = Intent::sign(
        &receiver,
        receiver_key,
        receiver_next,
        Mode::Direct,
        versioned_spk(&ordinary_spk()),
        FEE,
    )?;
    let rotation = build_batch(&builder, &[Leg::payment(&receiver, &outgoing)], None)?;
    let rotated = Vault::at(&rotation.tx, 0, receiver_next, THRESHOLD)?;
    assert_eq!(rotated.output.covenant_id, receiver.output.covenant_id);
    assert_ne!(
        rotated.output.utxo.script_public_key,
        receiver.output.utxo.script_public_key
    );
    let after = build_batch(&builder, &[Leg::credit(&sender, &credit, &rotated)], None)?;
    assert_eq!(
        before.tx.inputs[0].signature_script,
        after.tx.inputs[0].signature_script
    );
    assert_eq!(
        after.tx.inputs[1].previous_outpoint,
        rotated.output.outpoint
    );
    assert_eq!(
        after.tx.outputs[1].script_public_key,
        rotated.output.utxo.script_public_key
    );
    assert_eq!(
        after.tx.outputs[1].value,
        rotated.output.utxo.amount + credit.fields.payment
    );
    Ok(())
}

#[test]
fn unsigned_receive_only_advances_value_and_preserves_the_guard_and_threshold() -> Result<()> {
    let builder = TxBuilder::new(artifact())?;
    let vault = genesis(&builder, 0x41, [0x51; 32])?;
    let deposit = receive(&builder, &vault, 2 * THRESHOLD as u64, 0x42)?;
    let next = Vault::at(&deposit.tx, 0, vault.guard, vault.min_receive)?;
    assert_eq!(next.output.covenant_id, vault.output.covenant_id);
    assert_eq!(
        next.output.utxo.script_public_key,
        vault.output.utxo.script_public_key
    );

    // Recheck the vault independently: changing an output also invalidates
    // the donor's SIGHASH_ALL, which is not what these tests must exercise.
    for value in [
        vault.output.utxo.amount - 1,
        vault.output.utxo.amount,
        vault.output.utxo.amount + THRESHOLD as u64 - 1,
    ] {
        assert!(
            rejects_at(&deposit, 0, |tx| tx.outputs[0].value = value),
            "accepted invalid successor balance {value}"
        );
    }
    for (guard, threshold) in [([0x78; 32], THRESHOLD), (vault.guard, THRESHOLD + 1)] {
        let replacement = builder.covenant_utxo(
            VAULT,
            state! { guard: guard, min_receive: threshold },
            next.output.utxo.amount,
            0,
            false,
            Some(next.output.covenant_id),
        )?;
        assert!(
            rejects_at(&deposit, 0, |tx| tx.outputs[0].script_public_key =
                replacement.script_public_key),
            "accepted changed receive state"
        );
    }
    for edit in [
        (|tx: &mut Transaction| tx.version = 2) as fn(&mut Transaction),
        |tx| tx.lock_time = 1,
        |tx| tx.gas = 1,
        |tx| tx.inputs[0].sequence = 1,
        |tx| tx.payload.push(1),
        |tx| tx.subnetwork_id = kaspa_consensus_core::subnets::SubnetworkId::from_byte(3),
    ] {
        assert!(
            rejects_at(&deposit, 0, edit),
            "accepted a transaction outside the native receive profile"
        );
    }
    assert!(
        rejects_at(&deposit, 0, |tx| tx.outputs.push(tx.outputs[0].clone())),
        "accepted two vault successors"
    );
    assert!(
        rejects_at(&deposit, 0, |tx| tx.outputs[0].script_public_key =
            ordinary_spk()),
        "accepted a direct diversion"
    );
    assert!(
        rejects_at(&deposit, 0, |tx| tx.outputs[0].covenant = None),
        "accepted removal of vault binding"
    );
    Ok(())
}

#[test]
fn pay_checks_signed_economics_recipient_mode_and_covenant_identity() -> Result<()> {
    let builder = TxBuilder::new(artifact())?;
    let previous = [0x61; 32];
    for (tag, as_receipt) in [(0x62, false), (0x63, true)] {
        let key = SigningKey::from_seed([tag; 32]);
        let head = link(previous, key.public_key());
        let vault = genesis(&builder, tag, head)?;
        let mode = if as_receipt {
            Mode::Receipt
        } else {
            Mode::Direct
        };
        let intent = Intent::sign(
            &vault,
            key,
            previous,
            mode,
            versioned_spk(&ordinary_spk()),
            0,
        )?;
        let sponsor = Funding::fixture(0x64, 1_000_000_000);
        let paid = build_batch(&builder, &[Leg::payment(&vault, &intent)], Some(&sponsor))?;
        assert!(
            rejects_at(&paid, 1, |t| t.outputs[0].value -= 1),
            "accepted extra vault debit"
        );
        assert!(
            rejects_at(&paid, 1, |t| t.outputs[1].value -= 1),
            "accepted wrong payment"
        );
        assert!(
            rejects_at(&paid, 1, |t| t.outputs[1].script_public_key =
                t.outputs[0].script_public_key.clone()),
            "accepted destination substitution"
        );
        assert!(
            rejects_at(&paid, 1, |t| t.outputs.swap(0, 1)),
            "accepted diverted continuation"
        );
        assert!(
            rejects_at(&paid, 1, |t| {
                t.outputs[1].covenant = if as_receipt {
                    None
                } else {
                    t.outputs[0].covenant
                };
            }),
            "accepted changed payment mode"
        );
        let different_id = genesis(&builder, 0x65, head)?;
        assert_ne!(different_id.output.covenant_id, vault.output.covenant_id);
        assert!(
            build_batch(
                &builder,
                &[Leg::payment(&different_id, &intent)],
                Some(&sponsor)
            )
            .is_err(),
            "accepted an intent under a second ID"
        );

        if as_receipt {
            let issued = CovenantOutput::from_tx(&paid.tx, 1)?;
            let claim = settle(
                &builder,
                &issued,
                &ordinary_spk(),
                &Funding::fixture(0x66, 1_000_000_000),
            )?;
            assert!(
                rejects_at(&claim, 0, |t| t.outputs[0].value -= 1),
                "accepted a shaved receipt"
            );
            assert!(
                rejects_at(&claim, 0, |t| t.outputs[0].script_public_key =
                    paid.tx.outputs[0].script_public_key.clone()),
                "accepted redirected receipt"
            );
            assert!(
                rejects_at(&claim, 0, |t| t.outputs[0].covenant =
                    Some(CovenantBinding::new(0, issued.covenant_id))),
                "receipt created a continuation"
            );
        }
    }
    Ok(())
}

#[test]
fn credit_checks_receiver_identity_order_state_and_net_increase() -> Result<()> {
    let builder = TxBuilder::new(artifact())?;
    let previous = [0x91; 32];
    let key = SigningKey::from_seed([0x92; 32]);
    let sender = genesis(&builder, 0x93, link(previous, key.public_key()))?;
    let receiver = genesis(&builder, 0x94, [0x95; 32])?;
    let intent = Intent::sign(
        &sender,
        key,
        previous,
        Mode::Credit,
        receiver.output.covenant_id.as_bytes().to_vec(),
        0,
    )?;
    let sponsor = Funding::fixture(0x96, 1_000_000_000);
    let credit = build_batch(
        &builder,
        &[Leg::credit(&sender, &intent, &receiver)],
        Some(&sponsor),
    )?;
    assert!(
        rejects_at(&credit, 1, |t| t.outputs[1].value -= 1),
        "signed net credit is exact"
    );
    assert!(
        rejects_at(&credit, 1, |t| t.outputs[1].script_public_key =
            t.outputs[0].script_public_key.clone()),
        "sender accepted different receiver state"
    );
    assert!(
        rejects_at(&credit, 2, |t| t.outputs[1].value =
            receiver.output.utxo.amount),
        "receiver accepted zero increase"
    );
    let wrong_receiver = genesis(&builder, 0x97, receiver.guard)?;
    assert!(
        build_batch(
            &builder,
            &[Leg::credit(&sender, &intent, &wrong_receiver)],
            Some(&sponsor)
        )
        .is_err()
    );
    // Move only the sponsor between sender and recipient while retaining
    // valid continuations. Local vault authorization must reject the gap.
    let mut reordered = credit.tx.clone();
    let mut entries = credit.entries.clone();
    reordered.inputs.swap(0, 1);
    entries.swap(0, 1);
    reordered.outputs[0].covenant = Some(CovenantBinding::new(0, sender.output.covenant_id));
    reordered.inputs[0].compute_commit = kaspa_consensus_core::mass::ComputeBudget(u16::MAX).into();
    assert!(Executed::verify_input(&reordered, &entries, 0).is_err());
    // Rebase is available after a receive. Once a pay actually rotates
    // the sender guard this old proof must stop working.
    let rotated = Vault::at(&credit.tx, 0, previous, THRESHOLD)?;
    let received = Vault::at(&credit.tx, 1, receiver.guard, THRESHOLD)?;
    assert!(
        build_batch(
            &builder,
            &[Leg::credit(&rotated, &intent, &received)],
            Some(&sponsor)
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn migration_checks_every_ordinary_input_and_funds_one_vault() -> Result<()> {
    let data = migration::measure(artifact())?;
    // The Python simulator tests load this same reference. A changed fixture
    // must be reviewed before refreshing the published numbers.
    let reference: serde_json::Value =
        serde_json::from_str(include_str!("../../../tools/migration/launch.json"))?;
    assert_eq!(data, reference);
    assert_eq!(data["blocks_per_second"], MAINNET_PARAMS.bps());
    assert_eq!(data["sompi_per_kas"], 100_000_000);
    assert_eq!(data["output_sompi"], OPENING_BALANCE);
    assert_eq!(data["fixture_fee_sompi"], FEE);
    let profiles = data["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 3);
    for (row, count) in profiles.iter().zip([1, 4, 16]) {
        assert_eq!(row["inputs"], count);
        let units = row["script_units"].as_array().unwrap();
        assert_eq!(units.len(), count);
        assert!(units.iter().all(|n| n.as_u64().unwrap() > 0));
        assert!(row["estimated_tx_bytes"].as_u64().unwrap() > 0);
        for key in ["compute", "transient", "storage"] {
            let cost = row["mass"][key].as_u64().unwrap();
            assert!(cost <= data["limits"][key].as_u64().unwrap());
        }
        assert!(
            row["mass"]["storage"].as_u64().unwrap() < row["mass"]["compute"].as_u64().unwrap()
        );
        assert!((1..=FEE).contains(&row["relay_floor_sompi"].as_u64().unwrap()));
    }
    Ok(())
}

#[test]
fn migration_checks_storage_sensitivity_for_small_single_input_vaults() -> Result<()> {
    use kaspa_consensus_core::constants::SOMPI_PER_KASPA;

    // Hold the fee, receive policy and transaction shape fixed. The 200 KAS
    // compute bottleneck cannot be extrapolated to small balances.
    for (kas, expected_storage, expected_capacity) in
        [(1, 33_334, 14), (10, 3_048, 164), (18, 1_682, 297)]
    {
        let data = migration::measure_at(artifact(), kas * SOMPI_PER_KASPA)?;
        let row = &data["profiles"][0];
        assert_eq!(row["inputs"], 1);
        assert_eq!(row["mass"]["storage"], expected_storage);
        let capacity = ["compute", "transient", "storage"]
            .iter()
            .filter_map(|&key| {
                data["limits"][key]
                    .as_u64()?
                    .checked_div(row["mass"][key].as_u64()?)
            })
            .min();
        assert_eq!(capacity, Some(expected_capacity));
        assert_eq!(
            MAINNET_PARAMS.block_mass_limits.storage / expected_storage,
            expected_capacity
        );
    }
    Ok(())
}
