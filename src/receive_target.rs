#![doc = include_str!("../docs/donor.md")]

use std::error::Error;

use argent_runtime::{ContextInput, TxBuilder, TxContext, state};
use kaspa_consensus_core::{
    Hash,
    constants::MAX_SOMPI,
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{CovenantBinding, TransactionOutpoint, UtxoEntry},
};

use crate::ots::{VaultSalt, Word};

/// Public recipient state for one verified KOC2 Vault. Borrowed receives keep
/// all four fields. An owner payment changes the guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiveTarget {
    pub covenant_id: Hash,
    pub guard: Word,
    pub vault_salt: VaultSalt,
    pub min_receive: u64,
}

impl ReceiveTarget {
    /// Append one borrowed input and its state-preserving successor. Supply
    /// the actual UTXO entry fetched for `live_point` on the intended network.
    /// The primary artifact of `builder` must be the trusted ReceiveVault app.
    /// `increase` and `min_receive` are in sompi.
    pub fn append<'a>(
        &self,
        builder: &TxBuilder<'_>,
        context: TxContext<'a>,
        live_point: TransactionOutpoint,
        live: &UtxoEntry,
        increase: u64,
    ) -> Result<TxContext<'a>, Box<dyn Error>> {
        if self.guard == [0; 32] || self.covenant_id == Hash::default() {
            return Err("recipient guard and covenant ID must be nonzero".into());
        }
        if live.covenant_id != Some(self.covenant_id) {
            return Err("live UTXO does not belong to the recipient covenant ID".into());
        }
        if !(1..=MAX_SOMPI).contains(&self.min_receive) || increase < self.min_receive {
            return Err("invalid receive minimum or deposit below the minimum".into());
        }
        if live.amount == 0 {
            return Err("live Vault must have a positive balance".into());
        }
        let next_amount = live
            .amount
            .checked_add(increase)
            .filter(|value| *value <= MAX_SOMPI)
            .ok_or("receive would exceed the Kaspa money range")?;
        let min_receive = i64::try_from(self.min_receive)?;
        let state =
            state! { guard: self.guard, vault_salt: self.vault_salt, min_receive: min_receive };
        let expected = builder.genesis_output("Vault", state.clone(), live.amount)?;
        if live.script_public_key != expected.script_public_key {
            return Err("live script does not match the trusted Vault, guard and minimum".into());
        }
        if context.lock_time != 0
            || context.subnetwork_id != SUBNETWORK_ID_NATIVE
            || context.gas != 0
            || !context.payload.is_empty()
        {
            return Err(
                "Vault.receive requires zero lock time, native lane, zero gas and empty payload"
                    .into(),
            );
        }
        if context.inputs.iter().any(|input| match input {
            ContextInput::Actor(input) | ContextInput::UnboundActor(input) => {
                input.outpoint == live_point
            }
            ContextInput::Ordinary(input) => input.outpoint == live_point,
        }) {
            return Err("transaction already spends the recipient outpoint".into());
        }
        let receiver = u16::try_from(context.inputs.len())?;
        Ok(context
            .actor_input(
                "Vault",
                state.clone(),
                "receive",
                live_point,
                live.clone(),
                0,
            )
            .actor_output(
                "Vault",
                state,
                CovenantBinding::new(receiver, self.covenant_id),
                next_amount,
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use argent_runtime::{Artifact, InputSigScript};
    use kaspa_addresses::{Address, Prefix, Version};
    use kaspa_consensus_core::{hashing::sighash_type::SIG_HASH_ALL, sign::sign_input};
    use kaspa_txscript::pay_to_address_script;
    use std::{path::Path, sync::OnceLock};

    fn builder() -> TxBuilder<'static> {
        static ARTIFACT: OnceLock<Artifact> = OnceLock::new();
        let artifact = ARTIFACT.get_or_init(|| {
            let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("contracts/receive_vault.ag");
            let directory = tempfile::tempdir().unwrap();
            argent::build_file(source, directory.path()).unwrap()
        });
        TxBuilder::new(artifact).unwrap()
    }

    fn receiver(builder: &TxBuilder<'_>) -> (ReceiveTarget, TransactionOutpoint, UtxoEntry) {
        let target = ReceiveTarget {
            covenant_id: Hash::from_bytes([0xb1; 32]),
            guard: [0xb2; 32],
            vault_salt: [0xb3; 16],
            min_receive: 100_000_000,
        };
        let point = TransactionOutpoint::new(Hash::from_bytes([0x71; 32]), 2);
        let entry = builder
            .covenant_utxo(
                "Vault",
                state! { guard: target.guard, vault_salt: target.vault_salt, min_receive: target.min_receive as i64 },
                5_000_000_000,
                0,
                false,
                Some(target.covenant_id),
            )
            .unwrap();
        (target, point, entry)
    }

    #[test]
    fn donor_first_transaction_executes_a_minimum_deposit_at_the_real_indexes() {
        let builder = builder();
        let (target, point, entry) = receiver(&builder);
        let key = hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap();
        let spk = pay_to_address_script(&Address::new(Prefix::Testnet, Version::PubKey, &key));
        let donor = UtxoEntry::new(500_000_000, spk.clone(), 1, false, None);
        let donor_point = TransactionOutpoint::new(Hash::from_bytes([0x66; 32]), 3);
        let sign = InputSigScript::with_transaction(|tx, index| {
            let mut demo_secret = [0; 32];
            demo_secret[31] = 1;
            sign_input(&tx.as_verifiable(), index, &demo_secret, SIG_HASH_ALL)
        });
        let context =
            TxContext::new()
                .input(donor_point, donor, sign, 0)
                .output(spk, None, 350_000_000);
        let context = target
            .append(&builder, context, point, &entry, target.min_receive)
            .unwrap();
        let tx = builder.build(&context).unwrap();
        assert_eq!(tx.inputs[0].previous_outpoint, donor_point);
        assert_eq!(tx.inputs[1].previous_outpoint, point);
        assert_eq!(tx.outputs[0].value, 350_000_000);
        assert_eq!(
            tx.outputs[1].covenant,
            Some(CovenantBinding::new(1, target.covenant_id))
        );
        assert_eq!(tx.outputs[1].script_public_key, entry.script_public_key);
        assert_eq!(tx.outputs[1].value, entry.amount + target.min_receive);
    }

    #[test]
    fn rejects_wrong_recipient_state_and_invalid_deposits() {
        let builder = builder();
        let (target, point, entry) = receiver(&builder);
        let rejected = |t: ReceiveTarget, live: &UtxoEntry, delta| {
            t.append(&builder, TxContext::new(), point, live, delta)
                .is_err()
        };
        assert!(rejected(
            ReceiveTarget {
                covenant_id: Hash::from_bytes([1; 32]),
                ..target
            },
            &entry,
            target.min_receive
        ));
        assert!(rejected(
            ReceiveTarget {
                guard: [4; 32],
                ..target
            },
            &entry,
            target.min_receive
        ));
        assert!(rejected(
            ReceiveTarget {
                min_receive: 1,
                ..target
            },
            &entry,
            target.min_receive
        ));
        assert!(rejected(target, &entry, target.min_receive - 1));
        for amount in [0, MAX_SOMPI, u64::MAX] {
            let mut bad = entry.clone();
            bad.amount = amount;
            assert!(rejected(target, &bad, target.min_receive));
        }
        let context = TxContext::new().input(point, entry.clone(), Vec::new(), 0);
        assert!(
            target
                .append(&builder, context, point, &entry, target.min_receive)
                .is_err()
        );
    }
}
