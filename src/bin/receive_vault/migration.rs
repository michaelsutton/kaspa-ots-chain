//! Ordinary fixture inputs funding one new KOC2 vault. No wallet or node I/O.

use super::*;
use kaspa_consensus_core::constants::SOMPI_PER_KASPA;
use serde_json::{Value, json};

pub(super) fn measure(artifact: &Artifact) -> Result<Value> {
    measure_at(artifact, OPENING_BALANCE)
}

pub(super) fn measure_at(artifact: &Artifact, balance: u64) -> Result<Value> {
    let funding = balance.checked_add(FEE).ok_or("funding amount overflow")?;
    let builder = TxBuilder::new(artifact)?;
    let calc = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
    let limits = MAINNET_PARAMS.block_mass_limits;
    let mut profiles = Vec::new();
    for count in [1u8, 4, 16] {
        let amount = funding / u64::from(count);
        let mut context = TxContext::new();
        let mut entries = Vec::new();
        for index in 0..count {
            let input = Funding::fixture(count + index, amount);
            context = input.append(context);
            entries.push(input.entry);
        }
        // Only a public fixture. The simulation neither creates nor exports wallets.
        let guard = link([0; 32], SigningKey::from_seed([count; 32]).public_key());
        let context = context.actor_genesis_output(
            0,
            "launch::receive_vault",
            VAULT,
            state! { guard: guard, min_receive: THRESHOLD },
            balance,
        );
        let launch = Executed::build(&builder, &context, entries)?;
        let output = kaspa_ots_chain::advanced_genesis::verify_vault_genesis(
            &launch.tx,
            &builder,
            guard,
            THRESHOLD as u64,
        )?;
        let total: u64 = launch.entries.iter().map(|u| u.amount).sum();
        if launch.tx.inputs.len() != usize::from(count)
            || launch.units.len() != launch.tx.inputs.len()
            || launch.tx.outputs.len() != 1
            || output.utxo.amount != balance
            || total != funding
        {
            return Err("unexpected migration funding shape".into());
        }
        let mass = calc.calc_non_contextual_masses(&launch.tx);
        // This is the non-contextual policy estimate used by Executed::report.
        let relay_floor = mass.normalized_max(&limits.cofactors()) * 100;
        if relay_floor > FEE {
            return Err("fixture fee is below the estimated relay floor".into());
        }
        profiles.push(json!({
            "inputs": count,
            "script_units": launch.units,
            "estimated_tx_bytes": transaction_estimated_serialized_size(&launch.tx),
            "mass": {
                "compute": mass.compute_mass,
                "transient": mass.transient_mass,
                "storage": launch.tx.storage_mass()
            },
            "relay_floor_sompi": relay_floor
        }));
    }
    Ok(json!({
        "scenario": "ordinary-to-koc2-genesis",
        "blocks_per_second": MAINNET_PARAMS.bps(),
        "sompi_per_kas": SOMPI_PER_KASPA,
        "output_sompi": balance,
        "fixture_fee_sompi": FEE,
        "limits": {
            "compute": limits.compute,
            "transient": limits.transient,
            "storage": limits.storage
        },
        "profiles": profiles
    }))
}
