//! Bootstrap verification for the closed Vault and Receipt covenant family.

use std::error::Error;

use argent_runtime::{CovenantOutput, TxBuilder, state};
use kaspa_consensus_core::{
    constants::{MAX_SOMPI, TX_VERSION_TOCCATA},
    hashing::{covenant_id::covenant_id, tx as tx_hash},
    tx::Transaction,
};

use crate::ots::{VaultSalt, Word};

/// Verify the singleton starting Vault in an accepted funding transaction.
///
/// The builder must contain the trusted receive-vault artifact. Ordinary
/// funding change is supported at any index. The sole bound output must
/// commit to the supplied state and its actual authorizing funding outpoint.
///
/// A scanner must independently establish consensus acceptance on its intended
/// network. Use verified funding UTXO data to check that the authorizing input
/// did not already carry this covenant ID. Compare the result with the wallet's
/// recorded ID or authenticate the original funding outpoint: anyone can fund
/// a different genuine genesis using a public guard. Tracking the current
/// unspent successor and securing the signing keys remain the caller's job.
pub fn verify_vault_genesis(
    tx: &Transaction,
    builder: &TxBuilder<'_>,
    guard: Word,
    vault_salt: VaultSalt,
    min_receive: u64,
) -> Result<CovenantOutput, Box<dyn Error>> {
    if tx.version != TX_VERSION_TOCCATA || tx.is_coinbase() {
        return Err("expected an ordinary Toccata funding transaction".into());
    }
    if guard == [0; 32] {
        return Err("initial Vault guard must be nonzero".into());
    }
    if !(1..=MAX_SOMPI).contains(&min_receive) {
        return Err(
            "initial Vault receive minimum must be positive and within the money range".into(),
        );
    }
    let min_receive = i64::try_from(min_receive)?;
    let mut bound = tx
        .outputs
        .iter()
        .enumerate()
        .filter_map(|(index, output)| output.covenant.map(|binding| (index, output, binding)));
    let (index, output, binding) = bound.next().ok_or("missing genesis covenant output")?;
    if bound.next().is_some() {
        return Err("Vault genesis requires exactly one bound output".into());
    }
    if output.value == 0 || output.value > MAX_SOMPI {
        return Err("invalid Vault funding amount".into());
    }
    let expected = builder.genesis_output(
        "Vault",
        state! { guard: guard, vault_salt: vault_salt, min_receive: min_receive },
        output.value,
    )?;
    if output.script_public_key != expected.script_public_key {
        return Err("genesis output does not match the trusted Vault and initial state".into());
    }
    let input = tx
        .inputs
        .get(usize::from(binding.authorizing_input))
        .ok_or("genesis references a missing funding input")?;
    let index = u32::try_from(index)?;
    let id = covenant_id(input.previous_outpoint, std::iter::once((index, output)));
    if binding.covenant_id != id {
        return Err("covenant ID does not commit to this singleton genesis".into());
    }
    if tx.id() != tx_hash::id(tx) {
        return Err("funding transaction ID does not match its contents".into());
    }
    Ok(CovenantOutput::from_tx(tx, index)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use argent_runtime::Artifact;
    use kaspa_consensus_core::{
        Hash,
        tx::{GenesisCovenantGroup, ScriptPublicKey, TransactionOutpoint, TransactionOutput},
    };
    use std::{path::Path, sync::OnceLock};

    const GUARD: Word = [0x5a; 32];
    const VAULT_SALT: VaultSalt = [0x4c; 16];
    const MIN_RECEIVE: u64 = 100;

    fn builder() -> TxBuilder<'static> {
        static ARTIFACT: OnceLock<Artifact> = OnceLock::new();
        let artifact = ARTIFACT.get_or_init(|| {
            let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("contracts/receive_vault.ag");
            let directory = tempfile::tempdir().unwrap();
            argent::build_file(source, directory.path()).unwrap()
        });
        TxBuilder::new(artifact).unwrap()
    }

    fn funding(builder: &TxBuilder<'_>, anchor: u8) -> Transaction {
        let point = |tag| TransactionOutpoint::new(Hash::from_bytes([tag; 32]), 3);
        let change = TransactionOutput::new(50, ScriptPublicKey::default());
        let vault = builder
            .genesis_output(
                "Vault",
                state! { guard: GUARD, vault_salt: VAULT_SALT, min_receive: MIN_RECEIVE as i64 },
                2_000,
            )
            .unwrap();
        let mut tx = TxBuilder::transaction(
            vec![
                TxBuilder::transaction_input(point(0x10), vec![]),
                TxBuilder::transaction_input(point(anchor), vec![]),
            ],
            vec![change, vault],
        );
        TxBuilder::populate_genesis_covenants(&mut tx, &[GenesisCovenantGroup::new(1, vec![1])])
            .unwrap();
        tx
    }

    #[test]
    fn verifies_the_actor_at_its_real_index_and_funding_outpoint() {
        let builder = builder();
        let tx = funding(&builder, 0x11);
        let vault = verify_vault_genesis(&tx, &builder, GUARD, VAULT_SALT, MIN_RECEIVE).unwrap();
        assert_eq!(vault.outpoint, TransactionOutpoint::new(tx.id(), 1));
        assert_eq!(vault.utxo.amount, 2_000);
        assert_eq!(
            vault.utxo.script_public_key,
            tx.outputs[1].script_public_key
        );
        assert_eq!(vault.utxo.covenant_id, Some(vault.covenant_id));
        assert!(verify_vault_genesis(&tx, &builder, [0xaa; 32], VAULT_SALT, MIN_RECEIVE).is_err());
        assert!(verify_vault_genesis(&tx, &builder, GUARD, VAULT_SALT, MIN_RECEIVE + 1).is_err());
        assert!(verify_vault_genesis(&tx, &builder, GUARD, [0; 16], MIN_RECEIVE).is_err());
        assert!(verify_vault_genesis(&tx, &builder, GUARD, VAULT_SALT, 0).is_err());

        // A different funding anchor may legitimately copy the public state.
        // Import must pin the original ID separately.
        let other = funding(&builder, 0x12);
        let copy = verify_vault_genesis(&other, &builder, GUARD, VAULT_SALT, MIN_RECEIVE).unwrap();
        assert_ne!(vault.covenant_id, copy.covenant_id);
    }

    #[test]
    fn rejects_extra_genesis_members_including_a_valid_multi_output_group() {
        let builder = builder();
        let mut tx = funding(&builder, 0x20);
        tx.outputs[1].covenant = None;
        tx.outputs.push(tx.outputs[1].clone());
        TxBuilder::populate_genesis_covenants(&mut tx, &[GenesisCovenantGroup::new(1, vec![1, 2])])
            .unwrap();
        assert!(verify_vault_genesis(&tx, &builder, GUARD, VAULT_SALT, MIN_RECEIVE).is_err());

        // An unrelated bound output also falls outside this bootstrap format.
        let mut tx = funding(&builder, 0x21);
        TxBuilder::populate_genesis_covenants(&mut tx, &[GenesisCovenantGroup::new(0, vec![0])])
            .unwrap();
        assert!(verify_vault_genesis(&tx, &builder, GUARD, VAULT_SALT, MIN_RECEIVE).is_err());
    }

    #[test]
    fn rejects_claimed_genesis_with_uncommitted_or_stale_fields() {
        let builder = builder();
        let tx = funding(&builder, 0x30);
        let rejected = |candidate: &Transaction| {
            verify_vault_genesis(candidate, &builder, GUARD, VAULT_SALT, MIN_RECEIVE).is_err()
        };
        let mut altered = tx.clone();
        altered.inputs[1].previous_outpoint.index += 1;
        altered.finalize();
        assert!(rejected(&altered));
        let mut altered = tx.clone();
        altered.outputs[1].value += 1;
        altered.finalize();
        assert!(rejected(&altered));
        let mut altered = tx.clone();
        altered.outputs[1]
            .covenant
            .as_mut()
            .unwrap()
            .authorizing_input = 9;
        altered.finalize();
        assert!(rejected(&altered));
        let mut altered = tx.clone();
        altered.outputs[1].covenant = None;
        altered.finalize();
        assert!(rejected(&altered));
        let mut stale = tx;
        stale.outputs[0].value += 1;
        assert!(rejected(&stale));
    }
}
