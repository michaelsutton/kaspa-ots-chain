//! A wallet pays an ordinary address while the recipient changes its PQ key.

use super::*;
use kaspa_consensus_core::constants::SOMPI_PER_KASPA;
use kaspa_ots_chain::deposit_inbox::{Coin, Sweep, deposit_address, deposit_builder};

pub(super) fn run(request_out: Option<&Path>) -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let scratch = tempfile::tempdir()?;
    let vault_artifact = argent::build_file(
        root.join("contracts/receive_vault.ag"),
        scratch.path().join("vault"),
    )?;
    let inbox_artifact = argent::build_file(
        root.join("contracts/deposit_inbox.ag"),
        scratch.path().join("inbox"),
    )?;
    let builder = deposit_builder(&vault_artifact, &inbox_artifact)?;
    let owner = SigningKey::from_seed([0xb1; 32]);
    let next_guard = link([0; 32], SigningKey::from_seed([0xb2; 32]).public_key());
    let original = genesis(&builder, 0xb3, link(next_guard, owner.public_key()))?;
    let id = original.output.covenant_id;
    let address = deposit_address(&builder, id, Prefix::Testnet)?;
    println!("Offline example with public fixture keys and a testnet address.");
    println!("Vault ID {id}");
    println!("Deposit address {address}");

    // This is the payer's whole operation: a regular output without any covenant binding.
    let deposit_value = 5 * SOMPI_PER_KASPA;
    let payer = Funding::fixture(0xb4, 7 * SOMPI_PER_KASPA);
    let ordinary_payment = payer
        .append(TxContext::new())
        .output(pay_to_address_script(&address), None, deposit_value)
        .output(
            ordinary_spk(),
            None,
            payer.entry.amount - deposit_value - FEE,
        );
    let paid = Executed::build(&builder, &ordinary_payment, vec![payer.entry])?;
    let inbox_output = &paid.tx.outputs[0];
    assert!(inbox_output.covenant.is_none());
    let pending_kas = inbox_output.value / SOMPI_PER_KASPA;
    println!(
        "Payer sends {pending_kas} KAS. Inbox pending {pending_kas} KAS. Vault balance {} KAS.",
        original.output.utxo.amount / SOMPI_PER_KASPA
    );
    println!("Ordinary payment txid {}", paid.tx.id());

    let owner_payment = Intent::sign(
        &original,
        owner,
        next_guard,
        Mode::Direct,
        versioned_spk(&ordinary_spk()),
        0,
    )?;
    let rotated_tx = build_batch(
        &builder,
        &[Leg::payment(&original, &owner_payment)],
        Some(&Funding::fixture(0xb5, SOMPI_PER_KASPA)),
    )?;
    let rotated = Vault::at(&rotated_tx.tx, 0, next_guard, THRESHOLD)?;
    assert_ne!(
        rotated.output.utxo.script_public_key,
        original.output.utxo.script_public_key
    );
    assert_eq!(
        deposit_address(&builder, rotated.output.covenant_id, Prefix::Testnet)?,
        address
    );
    let debited = original.output.utxo.amount - rotated.output.utxo.amount;
    println!(
        "Owner pays {} KAS and rotates the key. Same deposit address. Inbox pending {pending_kas} KAS. Vault balance {} KAS.",
        debited / SOMPI_PER_KASPA,
        rotated.output.utxo.amount / SOMPI_PER_KASPA
    );

    let sponsor = Funding::fixture(0xb6, 2 * SOMPI_PER_KASPA);
    let sweep = Sweep {
        target: ReceiveTarget {
            covenant_id: id,
            guard: next_guard,
            vault_salt: VAULT_SALT,
            min_receive: THRESHOLD as u64,
        },
        deposit: Coin {
            outpoint: TransactionOutpoint::new(paid.tx.id(), 0),
            utxo: UtxoEntry::new(
                inbox_output.value,
                inbox_output.script_public_key.clone(),
                0,
                false,
                None,
            ),
        },
        vault: Coin {
            outpoint: rotated.output.outpoint,
            utxo: rotated.output.utxo.clone(),
        },
        sponsor: Coin {
            outpoint: sponsor.point,
            utxo: sponsor.entry,
        },
        fee: FEE,
        top_up: 0,
    };
    let swept = sweep.build(&builder, &MAINNET_PARAMS, Funding::unlock())?;
    let credited = Vault::at(&swept, 0, next_guard, THRESHOLD)?;
    assert_eq!(credited.output.covenant_id, id);
    assert_eq!(
        credited.output.utxo.script_public_key,
        rotated.output.utxo.script_public_key
    );
    assert_eq!(
        credited.output.utxo.amount,
        rotated.output.utxo.amount + deposit_value
    );
    println!(
        "Sweep verified. Inbox pending 0 KAS. Vault balance {} KAS. The sponsor paid {} sompi. The recipient signed nothing to receive.",
        credited.output.utxo.amount / SOMPI_PER_KASPA,
        sweep.fee
    );
    println!("Sweep txid {}", swept.id());
    if let Some(path) = request_out {
        let file = std::fs::File::create_new(path)?;
        serde_json::to_writer_pretty(file, &sweep)?;
        println!("Wrote public offline sweep fixture to {}.", path.display());
    }
    Ok(())
}
