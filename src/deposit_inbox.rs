//! Ordinary P2SH deposits destined for a KOC2 vault. The stable address
//! commits only to the inbox program and an authenticated vault covenant ID.

use std::error::Error;

use argent_runtime::{
    Artifact, ArtifactBundle, InputSigScript, TxBuilder, TxContext, covenant_engine_flags,
    materialize_redeem_script, state,
};
use kaspa_addresses::{Address, Prefix};
use kaspa_consensus_core::{
    Hash,
    config::params::Params,
    constants::MAX_SOMPI,
    hashing::sighash::SigHashReusedValuesUnsync,
    mass::MassCalculator,
    tx::{PopulatedTransaction, ScriptPublicKey, Transaction, TransactionOutpoint, UtxoEntry},
};
use kaspa_txscript::{
    EngineCtx, EngineFlags, TxScriptEngine, caches::Cache, covenants::CovenantsContext,
    extract_script_pub_key_address,
};
use serde::{Deserialize, Serialize};
use silverscript_abi::encode_entry_sig_script;

use crate::receive_target::ReceiveTarget;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const INBOX: &str = "deposit_inbox::Inbox";

/// Attach the two trusted, independently compiled artifacts. The original
/// ReceiveVault is primary, so its existing receive-target API works as usual.
pub fn deposit_builder<'a>(vault: &'a Artifact, inbox: &'a Artifact) -> Result<DepositBuilder<'a>> {
    let bundle = ArtifactBundle::new(vault)?.with_artifact(inbox)?;
    Ok(DepositBuilder {
        transaction_builder: TxBuilder::from_bundle(&bundle)?,
        inbox,
    })
}

pub struct DepositBuilder<'a> {
    transaction_builder: TxBuilder<'a>,
    inbox: &'a Artifact,
}

impl<'a> std::ops::Deref for DepositBuilder<'a> {
    type Target = TxBuilder<'a>;
    fn deref(&self) -> &Self::Target {
        &self.transaction_builder
    }
}

impl DepositBuilder<'_> {
    // The inbox is ordinary P2SH, so an Argent actor_input (which requires a
    // covenant ID) cannot spend it. Use the exact compiler ABI entry witness.
    fn inbox_unlock(&self, vault_id: Hash) -> Result<Vec<u8>> {
        let abi = &self.inbox.sil_abi;
        let contract = abi.contracts.get("Inbox").ok_or("missing Inbox contract")?;
        let entry = contract.entry("sweep").ok_or("missing Inbox.sweep entry")?;
        let state = state! { vault_id: vault_id.as_bytes() };
        let redeem = materialize_redeem_script(abi, contract, &state)?;
        let args = encode_entry_sig_script(abi, "Inbox", contract, "sweep", entry, &[])?;
        Ok(
            kaspa_txscript::pay_to_script_hash_signature_script_with_flags(
                redeem,
                args,
                covenant_engine_flags(),
            )?,
        )
    }
}

/// The sender's ordinary output must have this SPK and no covenant binding.
pub fn deposit_script(builder: &TxBuilder<'_>, vault_id: Hash) -> Result<ScriptPublicKey> {
    if vault_id == Hash::default() {
        return Err("a deposit inbox needs a nonzero vault ID".into());
    }
    Ok(builder
        .genesis_output(INBOX, state! { vault_id: vault_id.as_bytes() }, 1)?
        .script_public_key)
}

pub fn deposit_address(builder: &TxBuilder<'_>, vault_id: Hash, prefix: Prefix) -> Result<Address> {
    Ok(extract_script_pub_key_address(
        &deposit_script(builder, vault_id)?,
        prefix,
    )?)
}

/// A node-verified outpoint paired with the UTXO entry actually stored there.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coin {
    pub outpoint: TransactionOutpoint,
    pub utxo: UtxoEntry,
}

/// Public instructions for a single sweep. Every amount is in sompi.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sweep {
    #[serde(flatten, with = "target_fields")]
    pub target: ReceiveTarget,
    pub deposit: Coin,
    pub vault: Coin,
    pub sponsor: Coin,
    pub fee: u64,
    /// Additional KAS explicitly contributed by the sponsor to the vault.
    #[serde(default)]
    pub top_up: u64,
}

mod target_fields {
    use super::*;
    use serde::{Deserializer, Serializer, de::Error as _};

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fields {
        vault_id: Hash,
        guard: Hash,
        vault_salt: String,
        min_receive: u64,
    }

    pub fn serialize<S: Serializer>(
        target: &ReceiveTarget,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        Fields {
            vault_id: target.covenant_id,
            guard: Hash::from_bytes(target.guard),
            vault_salt: hex::encode(target.vault_salt),
            min_receive: target.min_receive,
        }
        .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<ReceiveTarget, D::Error> {
        let fields = Fields::deserialize(deserializer)?;
        Ok(ReceiveTarget {
            covenant_id: fields.vault_id,
            guard: fields.guard.as_bytes(),
            vault_salt: hex::FromHex::from_hex(fields.vault_salt).map_err(D::Error::custom)?,
            min_receive: fields.min_receive,
        })
    }
}

impl Sweep {
    pub fn credited(&self) -> Result<u64> {
        self.deposit
            .utxo
            .amount
            .checked_add(self.top_up)
            .ok_or_else(|| "deposit plus sponsor top-up overflows".into())
    }

    /// Build and execute the sweep against caller-supplied UTXOs, commit its
    /// storage mass and check all inputs using their actual compute budgets.
    /// The sponsor receives its change at its own SPK. Its wallet supplies the
    /// ordinary unlocking script. The depositor and vault owner supply none.
    pub fn build(
        &self,
        builder: &DepositBuilder<'_>,
        params: &Params,
        sponsor_unlock: InputSigScript<'_>,
    ) -> Result<Transaction> {
        if self.deposit.utxo.covenant_id.is_some()
            || self.deposit.utxo.script_public_key
                != deposit_script(builder, self.target.covenant_id)?
        {
            return Err(
                "expected an ordinary unbound payment to this vault's deposit address".into(),
            );
        }
        if self.sponsor.utxo.covenant_id.is_some()
            || self.sponsor.outpoint == self.deposit.outpoint
            || self.sponsor.outpoint == self.vault.outpoint
            || self.deposit.outpoint == self.vault.outpoint
        {
            return Err("sweep requires three distinct coins and an unbound fee sponsor".into());
        }
        let entries = [&self.deposit.utxo, &self.vault.utxo, &self.sponsor.utxo];
        if entries.iter().any(|utxo| utxo.amount == 0)
            || entries
                .iter()
                .try_fold(0u64, |total, u| total.checked_add(u.amount))
                .is_none_or(|total| total > MAX_SOMPI)
        {
            return Err(
                "sweep inputs must have positive amounts and a total within the supply".into(),
            );
        }
        let credited = self.credited()?;
        if credited < self.target.min_receive {
            return Err(format!(
                "vault minimum is {} sompi. Increase top_up by at least {} sompi",
                self.target.min_receive,
                self.target.min_receive - credited
            )
            .into());
        }
        let change = self
            .sponsor
            .utxo
            .amount
            .checked_sub(self.fee)
            .and_then(|available| available.checked_sub(self.top_up))
            .ok_or("sponsor cannot cover the specified fee and top-up")?;
        let context = TxContext::new().input(
            self.deposit.outpoint,
            self.deposit.utxo.clone(),
            builder.inbox_unlock(self.target.covenant_id)?,
            0,
        );
        let context = self.target.append(
            builder,
            context,
            self.vault.outpoint,
            &self.vault.utxo,
            credited,
        )?;
        let mut context = context.input(
            self.sponsor.outpoint,
            self.sponsor.utxo.clone(),
            sponsor_unlock,
            0,
        );
        if change > 0 {
            context = context.output(self.sponsor.utxo.script_public_key.clone(), None, change);
        }
        let mut tx = builder.build(&context)?;
        let calc = MassCalculator::new_with_consensus_params(params);
        let spent: Vec<UtxoEntry> = entries.into_iter().cloned().collect();
        let storage = calc
            .calc_contextual_masses(&PopulatedTransaction::new(&tx, spent.clone()))
            .ok_or("invalid sweep storage mass")?
            .storage_mass;
        let mass = calc.calc_non_contextual_masses(&tx);
        let limits = params.block_mass_limits;
        if storage > limits.storage
            || mass.compute_mass > limits.compute
            || mass.transient_mass > limits.transient
        {
            return Err("sweep exceeds a network block mass limit".into());
        }
        tx.set_storage_mass(storage);
        tx.finalize();
        let populated = PopulatedTransaction::new(&tx, spent);
        let cache = Cache::new(0);
        let reused = SigHashReusedValuesUnsync::new();
        let covenants = CovenantsContext::from_tx(&populated)?;
        for (index, input) in tx.inputs.iter().enumerate() {
            let engine = EngineCtx::new(&cache)
                .with_reused(&reused)
                .with_covenants_ctx(&covenants);
            let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
                &populated,
                input,
                index,
                entries[index],
                engine,
                EngineFlags::default(),
                input.compute_commit.allowed_script_units(),
            );
            vm.execute()?;
        }
        Ok(tx)
    }
}
