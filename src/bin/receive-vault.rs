//! Offline demonstration of KCC20-style receives and sponsor-independent PQ payments.
//! Funding keys and UTXOs in this binary are public fixtures.

#[path = "receive_vault/assemble.rs"]
mod assemble;
#[path = "receive_vault/inbox_demo.rs"]
mod inbox_demo;

use std::{
    collections::{BTreeMap, HashSet},
    error::Error,
    path::Path,
};

use argent_runtime::{
    Artifact, ArtifactValue, CovenantOutput, EntryCall, InputSigScript, TxBuilder, TxContext, args,
    state,
};
use kaspa_addresses::{Address, Prefix, Version};
use kaspa_consensus_core::{
    Hash,
    config::params::MAINNET_PARAMS,
    constants::MAX_SOMPI,
    hashing::{sighash::SigHashReusedValuesUnsync, sighash_type::SIG_HASH_ALL},
    mass::{MassCalculator, transaction_estimated_serialized_size},
    sign::sign_input,
    tx::{
        CovenantBinding, PopulatedTransaction, ScriptPublicKey, Transaction, TransactionOutpoint,
        UtxoEntry,
    },
};
use kaspa_ots_chain::{
    advanced::{Mode, Pay},
    deposit_inbox::{Coin, deposit_script},
    ots::{Signature, SigningKey, Word, link},
    receive_target::ReceiveTarget,
};
use kaspa_txscript::{
    EngineCtx, EngineFlags, TxScriptEngine, caches::Cache, covenants::CovenantsContext,
    pay_to_address_script,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const VAULT: &str = "Vault";
const OPENING_BALANCE: u64 = 20_000_000_000;
const THRESHOLD: i64 = 100_000_000;
const FEE: u64 = 50_000_000;

fn compile() -> Result<Artifact> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    Ok(argent::build_file(
        root.join("contracts/receive_vault.ag"),
        root.join("build/receive-vault"),
    )?)
}

fn ordinary_spk() -> ScriptPublicKey {
    let public_key =
        hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .expect("public fixture key");
    pay_to_address_script(&Address::new(Prefix::Testnet, Version::PubKey, &public_key))
}

#[derive(Clone)]
struct Funding {
    point: TransactionOutpoint,
    entry: UtxoEntry,
}

impl Funding {
    fn fixture(tag: u8, amount: u64) -> Self {
        Self {
            point: TransactionOutpoint::new(Hash::from_bytes([tag; 32]), 0),
            entry: UtxoEntry::new(amount, ordinary_spk(), 1, false, None),
        }
    }

    fn unlock() -> InputSigScript<'static> {
        InputSigScript::with_transaction(|tx, index| {
            let mut secret = [0; 32];
            secret[31] = 1;
            sign_input(&tx.as_verifiable(), index, &secret, SIG_HASH_ALL)
        })
    }

    fn append<'a>(&self, context: TxContext<'a>) -> TxContext<'a> {
        context.input(self.point, self.entry.clone(), Self::unlock(), 0)
    }
}

struct Vault {
    output: CovenantOutput,
    guard: Word,
    min_receive: i64,
}

impl Vault {
    fn at(tx: &Transaction, index: u32, guard: Word, min_receive: i64) -> Result<Self> {
        Ok(Self {
            output: CovenantOutput::from_tx(tx, index)?,
            guard,
            min_receive,
        })
    }

    fn state(&self) -> BTreeMap<String, ArtifactValue> {
        state! { guard: self.guard, min_receive: self.min_receive }
    }

    fn append<'a>(
        &self,
        context: TxContext<'a>,
        call: EntryCall<'a>,
        sequence: u64,
    ) -> TxContext<'a> {
        context.actor_input(
            VAULT,
            self.state(),
            call,
            self.output.outpoint,
            self.output.utxo.clone(),
            sequence,
        )
    }

    fn append_receive<'a>(
        &self,
        builder: &TxBuilder<'_>,
        context: TxContext<'a>,
        increase: u64,
    ) -> Result<TxContext<'a>> {
        ReceiveTarget {
            covenant_id: self.output.covenant_id,
            guard: self.guard,
            min_receive: self.min_receive.try_into()?,
        }
        .append(
            builder,
            context,
            self.output.outpoint,
            &self.output.utxo,
            increase,
        )
    }
}

struct Executed {
    tx: Transaction,
    entries: Vec<UtxoEntry>,
    units: Vec<u64>,
}

impl Executed {
    fn build(
        builder: &TxBuilder<'_>,
        context: &TxContext<'_>,
        entries: Vec<UtxoEntry>,
    ) -> Result<Self> {
        entries
            .iter()
            .try_fold(0u64, |total, entry| {
                total
                    .checked_add(entry.amount)
                    .filter(|&sum| entry.amount > 0 && sum <= MAX_SOMPI)
            })
            .ok_or("input amounts must be positive and within the Kaspa supply")?;
        let mut tx = builder.build(context)?;
        let mut outpoints = HashSet::new();
        if !tx
            .inputs
            .iter()
            .all(|input| outpoints.insert(input.previous_outpoint))
        {
            return Err("transaction inputs must have distinct outpoints".into());
        }
        let calc = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
        let populated = PopulatedTransaction::new(&tx, entries.clone());
        let storage = calc
            .calc_contextual_masses(&populated)
            .ok_or("invalid output amounts")?
            .storage_mass;
        if storage > MAINNET_PARAMS.block_mass_limits.storage {
            return Err("storage mass exceeds block limit".into());
        }
        tx.set_storage_mass(storage);
        tx.finalize();
        let units = (0..entries.len())
            .map(|i| Self::verify_input(&tx, &entries, i))
            .collect::<Result<_>>()?;
        Ok(Self { tx, entries, units })
    }

    /// Check the specified input with its *committed* execution limit. Tests can
    /// isolate the vault even when a mutation also invalidates a sponsor signature.
    fn verify_input(tx: &Transaction, entries: &[UtxoEntry], index: usize) -> Result<u64> {
        if tx.inputs.len() != entries.len() || index >= entries.len() {
            return Err("each input needs its spent UTXO".into());
        }
        let cache = Cache::new(0);
        let reused = SigHashReusedValuesUnsync::new();
        let populated = PopulatedTransaction::new(tx, entries.to_vec());
        let cov = CovenantsContext::from_tx(&populated)?;
        let input = &tx.inputs[index];
        let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
            &populated,
            input,
            index,
            &entries[index],
            EngineCtx::new(&cache)
                .with_reused(&reused)
                .with_covenants_ctx(&cov),
            EngineFlags::default(),
            input.compute_commit.allowed_script_units(),
        );
        vm.execute()?;
        Ok(vm.used_script_units().0)
    }

    fn report(&self, label: &str) -> Result<()> {
        let calc = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
        let mass = calc.calc_non_contextual_masses(&self.tx);
        let input_scripts: Vec<_> = self
            .tx
            .inputs
            .iter()
            .map(|i| i.signature_script.len())
            .collect();
        // Kaspa's P2SH engine takes the final data push as the live redeem
        // script. Verify its commitment so measurements include actual state.
        let mut redeem_bytes = Vec::new();
        for (input, spent) in self.tx.inputs.iter().zip(&self.entries) {
            if kaspa_txscript::script_class::ScriptClass::from_script(&spent.script_public_key)
                == kaspa_txscript::script_class::ScriptClass::ScriptHash
            {
                let op = kaspa_txscript::parse_script::<
                    PopulatedTransaction<'_>,
                    SigHashReusedValuesUnsync,
                >(&input.signature_script)
                .last()
                .ok_or("missing P2SH redeem script")??;
                let redeem = op.get_data();
                if kaspa_txscript::pay_to_script_hash_script(redeem) != spent.script_public_key {
                    return Err("final data push differs from the spent P2SH commitment".into());
                }
                redeem_bytes.push(redeem.len());
            } else {
                redeem_bytes.push(0);
            }
        }
        let fee = self.entries.iter().map(|u| u.amount).sum::<u64>()
            - self.tx.outputs.iter().map(|o| o.value).sum::<u64>();
        let limits = MAINNET_PARAMS.block_mass_limits;
        let capacity = [
            (limits.compute, mass.compute_mass),
            (limits.transient, mass.transient_mass),
            (limits.storage, self.tx.storage_mass()),
        ]
        .into_iter()
        .filter_map(|(limit, used)| limit.checked_div(used))
        .min()
        .unwrap_or_default();
        let relay_floor = mass.normalized_max(&limits.cofactors()) * 100;
        println!(
            "{label}  txid={}  input_script_bytes={input_scripts:?}  live_redeem_bytes={redeem_bytes:?}  estimated_tx_bytes={}  script_units={:?}  compute_mass={}  transient_mass={}  storage_mass={}  mass_only_txs_per_block={capacity}  default_relay_fee_floor_sompi={relay_floor}  fee_sompi={fee}",
            self.tx.id(),
            transaction_estimated_serialized_size(&self.tx),
            self.units,
            mass.compute_mass,
            mass.transient_mass,
            self.tx.storage_mass()
        );
        Ok(())
    }
}

fn genesis(builder: &TxBuilder<'_>, funding_tag: u8, guard: Word) -> Result<Vault> {
    let funding = Funding::fixture(funding_tag, OPENING_BALANCE + FEE);
    let context = funding.append(TxContext::new()).actor_genesis_output(
        0,
        "launch::receive_vault",
        VAULT,
        state! { guard: guard, min_receive: THRESHOLD },
        OPENING_BALANCE,
    );
    let launch = Executed::build(builder, &context, vec![funding.entry])?;
    let output = kaspa_ots_chain::advanced_genesis::verify_vault_genesis(
        &launch.tx,
        builder,
        guard,
        THRESHOLD as u64,
    )?;
    Ok(Vault {
        output,
        guard,
        min_receive: THRESHOLD,
    })
}

fn receive(builder: &TxBuilder<'_>, vault: &Vault, amount: u64, tag: u8) -> Result<Executed> {
    let donor = Funding::fixture(tag, amount + FEE);
    let context = donor.append(vault.append_receive(builder, TxContext::new(), amount)?);
    Executed::build(
        builder,
        &context,
        vec![vault.output.utxo.clone(), donor.entry],
    )
}

fn versioned_spk(spk: &ScriptPublicKey) -> Vec<u8> {
    spk.version()
        .to_be_bytes()
        .into_iter()
        .chain(spk.script().iter().copied())
        .collect()
}

struct Intent {
    fields: Pay,
    signature: Signature,
}

impl Intent {
    fn sign(
        vault: &Vault,
        key: SigningKey,
        previous: Word,
        mode: Mode,
        destination: Vec<u8>,
        allowance: u64,
    ) -> Result<Self> {
        let fields = Pay {
            covenant_id: vault.output.covenant_id.as_bytes(),
            guard: vault.guard,
            previous,
            min_receive: vault.min_receive.try_into()?,
            payment: 1_000_000_000,
            allowance,
            mode,
            destination,
        };
        let signature = key.sign_v2(&fields.transcript()?);
        Ok(Self { fields, signature })
    }

    fn call(&self) -> EntryCall<'static> {
        EntryCall::new("pay").args(args![
            self.fields.previous,
            self.fields.allowance as i64,
            self.fields.mode as i64,
            self.fields.destination.clone(),
            self.signature.salt,
            self.signature.proof.clone()
        ])
    }

    fn append_outputs<'a>(
        &self,
        context: TxContext<'a>,
        vault: &Vault,
        active: u16,
        available: u64,
    ) -> Result<TxContext<'a>> {
        let binding = CovenantBinding::new(active, vault.output.covenant_id);
        let change = available
            .checked_sub(self.fields.payment)
            .and_then(|v| v.checked_sub(self.fields.allowance))
            .ok_or("insufficient vault balance")?;
        if change == 0 {
            return Err("payment needs a positive continuing vault balance".into());
        }
        let context = context.actor_output(
            VAULT,
            state! { guard: self.fields.previous, min_receive: vault.min_receive },
            binding,
            change,
        );
        Ok(match self.fields.mode {
            Mode::Receipt => context.actor_output(
                "Receipt",
                state! { destination_hash: *blake3::hash(&self.fields.destination).as_bytes() },
                binding,
                self.fields.payment,
            ),
            Mode::Direct => {
                let bytes = &self.fields.destination;
                let spk = ScriptPublicKey::from_vec(
                    u16::from_be_bytes(bytes[0..2].try_into()?),
                    bytes[2..].to_vec(),
                );
                context.output(spk, None, self.fields.payment)
            }
            Mode::Credit => context,
        })
    }
}

struct Leg<'a> {
    sender: &'a Vault,
    intent: &'a Intent,
    receiver: Option<&'a Vault>,
    inbox: &'a [Coin],
}

impl<'a> Leg<'a> {
    fn payment(sender: &'a Vault, intent: &'a Intent) -> Self {
        Self {
            sender,
            intent,
            receiver: None,
            inbox: &[],
        }
    }
    fn credit(sender: &'a Vault, intent: &'a Intent, receiver: &'a Vault) -> Self {
        Self {
            sender,
            intent,
            receiver: Some(receiver),
            inbox: &[],
        }
    }
}

/// An Inbox-funded first leg consumes the deposit prefix before its sender.
/// Put the sponsor last in that case. Each credit receiver follows its sender.
fn build_batch(
    builder: &TxBuilder<'_>,
    payments: &[Leg<'_>],
    sponsor: Option<&Funding>,
) -> Result<Executed> {
    let mut context = TxContext::new();
    let mut entries = Vec::new();
    let inbox_funded = payments.first().is_some_and(|leg| !leg.inbox.is_empty());
    if let Some(sponsor) = sponsor.filter(|_| !inbox_funded) {
        context = sponsor.append(context);
        entries.push(sponsor.entry.clone());
    }
    for Leg {
        sender,
        intent,
        receiver,
        inbox,
    } in payments
    {
        if (intent.fields.mode == Mode::Credit) != receiver.is_some() {
            return Err("credit needs an adjacent receiver vault".into());
        }
        let mut available = sender.output.utxo.amount;
        let sequence = if inbox.is_empty() {
            0
        } else {
            if !entries.is_empty() || inbox.len() > 4 {
                return Err("one to four Inbox inputs must form the transaction prefix".into());
            }
            let vault_id = sender.output.covenant_id;
            let expected = deposit_script(builder, vault_id)?;
            for coin in *inbox {
                if coin.utxo.covenant_id.is_some() || coin.utxo.script_public_key != expected {
                    return Err("expected an unbound deposit to the sender's Inbox address".into());
                }
                available = available
                    .checked_add(coin.utxo.amount)
                    .filter(|sum| coin.utxo.amount > 0 && *sum <= MAX_SOMPI)
                    .ok_or("invalid Inbox amount or combined balance")?;
                context = context.unbound_actor_input(
                    "deposit_inbox::Inbox",
                    state! { vault_id: vault_id.as_bytes() },
                    EntryCall::new("spend").args(args![inbox.len() as i64]),
                    coin.outpoint,
                    coin.utxo.clone(),
                    0,
                );
                entries.push(coin.utxo.clone());
            }
            u64::MAX
        };
        let active = u16::try_from(entries.len())?;
        context = sender.append(context, intent.call(), sequence);
        entries.push(sender.output.utxo.clone());
        context = intent.append_outputs(context, sender, active, available)?;
        if let Some(receiver) = receiver {
            context = receiver.append_receive(builder, context, intent.fields.payment)?;
            entries.push(receiver.output.utxo.clone());
        }
    }
    if let Some(sponsor) = sponsor {
        if inbox_funded {
            context = sponsor.append(context);
            entries.push(sponsor.entry.clone());
        }
        context = context.output(
            ordinary_spk(),
            None,
            sponsor
                .entry
                .amount
                .checked_sub(FEE)
                .ok_or("insufficient sponsor balance")?,
        );
    }
    Executed::build(builder, &context, entries)
}

fn settle(
    builder: &TxBuilder<'_>,
    receipt: &CovenantOutput,
    destination: &ScriptPublicKey,
    sponsor: &Funding,
) -> Result<Executed> {
    let digest = *blake3::hash(&versioned_spk(destination)).as_bytes();
    let context = TxContext::new().actor_input(
        "Receipt",
        state! { destination_hash: digest },
        EntryCall::new("claim"),
        receipt.outpoint,
        receipt.utxo.clone(),
        0,
    );
    let context = sponsor
        .append(context)
        .output(destination.clone(), None, receipt.utxo.amount)
        .output(
            ordinary_spk(),
            None,
            sponsor
                .entry
                .amount
                .checked_sub(FEE)
                .ok_or("insufficient sponsor balance")?,
        );
    Executed::build(
        builder,
        &context,
        vec![receipt.utxo.clone(), sponsor.entry.clone()],
    )
}

fn scenario(artifact: &Artifact) -> Result<()> {
    let builder = TxBuilder::new(artifact)?;
    let owner = SigningKey::from_seed([0x11; 32]);
    let terminal = SigningKey::from_seed([0x22; 32]);
    let middle = link([0; 32], terminal.public_key());
    let head = link(middle, owner.public_key());
    let initial = genesis(&builder, 0x11, head)?;
    let ordinary = Intent::sign(
        &initial,
        owner,
        middle,
        Mode::Direct,
        versioned_spk(&ordinary_spk()),
        0,
    )?;
    let sponsor_a = Funding::fixture(0x31, 1_000_000_000);
    let original = build_batch(
        &builder,
        &[Leg::payment(&initial, &ordinary)],
        Some(&sponsor_a),
    )?;
    original.report("Owner payment before receipt (alternative)")?;

    let donor_amount = THRESHOLD as u64;
    let deposit = receive(&builder, &initial, donor_amount, 0x21)?;
    deposit.report("Unsigned receive")?;
    let topped_up = Vault::at(&deposit.tx, 0, head, THRESHOLD)?;
    let sponsor_b = Funding::fixture(0x32, 2_000_000_000);
    let rebased = build_batch(
        &builder,
        &[Leg::payment(&topped_up, &ordinary)],
        Some(&sponsor_b),
    )?;
    assert_eq!(
        original.tx.inputs[1].signature_script,
        rebased.tx.inputs[1].signature_script
    );
    assert_eq!(
        original.tx.outputs[0].value + donor_amount,
        rebased.tx.outputs[0].value
    );
    assert_ne!(original.tx.id(), rebased.tx.id());
    rebased.report("Same owner proof after receive, replacement sponsor")?;

    let funded = Vault::at(&rebased.tx, 0, middle, THRESHOLD)?;
    let fresh = link([0; 32], SigningKey::from_seed([0x33; 32]).public_key());
    let receipt = Intent::sign(
        &funded,
        terminal,
        fresh,
        Mode::Receipt,
        versioned_spk(&ordinary_spk()),
        0,
    )?;
    let peer = SigningKey::from_seed([0x44; 32]);
    let peer_next = link([0; 32], SigningKey::from_seed([0x55; 32]).public_key());
    let peer_vault = genesis(&builder, 0x12, link(peer_next, peer.public_key()))?;
    let peer_intent = Intent::sign(
        &peer_vault,
        peer,
        peer_next,
        Mode::Direct,
        versioned_spk(&ordinary_spk()),
        0,
    )?;
    let batch = build_batch(
        &builder,
        &[
            Leg::payment(&funded, &receipt),
            Leg::payment(&peer_vault, &peer_intent),
        ],
        Some(&Funding::fixture(0x34, 1_000_000_000)),
    )?;
    assert_eq!(batch.tx.outputs[1].covenant, batch.tx.outputs[0].covenant);
    assert_ne!(funded.output.covenant_id, peer_vault.output.covenant_id);
    batch.report("Two independent vaults, same-ID Receipt and ordinary payee")?;
    let issued = CovenantOutput::from_tx(&batch.tx, 1)?;
    let claimed = settle(
        &builder,
        &issued,
        &ordinary_spk(),
        &Funding::fixture(0x35, 1_000_000_000),
    )?;
    assert_eq!(claimed.tx.outputs[0].value, receipt.fields.payment);
    assert!(claimed.tx.outputs[0].covenant.is_none());
    claimed.report("Permissionless receipt claim")?;
    let sender = Vault::at(&batch.tx, 0, fresh, THRESHOLD)?;
    let receiver = Vault::at(&batch.tx, 2, peer_next, THRESHOLD)?;
    let next_head = link([0; 32], SigningKey::from_seed([0x77; 32]).public_key());
    let credit = Intent::sign(
        &sender,
        SigningKey::from_seed([0x33; 32]),
        next_head,
        Mode::Credit,
        receiver.output.covenant_id.as_bytes().to_vec(),
        0,
    )?;
    let transferred = build_batch(
        &builder,
        &[Leg::credit(&sender, &credit, &receiver)],
        Some(&Funding::fixture(0x36, 1_000_000_000)),
    )?;
    assert_eq!(
        transferred.tx.outputs[1].value,
        receiver.output.utxo.amount + credit.fields.payment
    );
    assert_eq!(
        transferred.tx.outputs[1].script_public_key,
        receiver.output.utxo.script_public_key
    );
    transferred.report("Vault-to-vault credit with unsigned receiver")?;
    let self_payer = SigningKey::from_seed([0x81; 32]);
    let self_next = link([0; 32], SigningKey::from_seed([0x82; 32]).public_key());
    let self_vault = genesis(&builder, 0x15, link(self_next, self_payer.public_key()))?;
    let self_paid = Intent::sign(
        &self_vault,
        self_payer,
        self_next,
        Mode::Direct,
        versioned_spk(&ordinary_spk()),
        FEE,
    )?;
    let unsponsored = build_batch(&builder, &[Leg::payment(&self_vault, &self_paid)], None)?;
    unsponsored.report("Direct payment with self-paid fee")?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let Some((command, args)) = args.split_first() {
        if command == "--inbox-demo" {
            return match args {
                [] => inbox_demo::run(None),
                [flag, file] if flag == "--request-out" => inbox_demo::run(Some(Path::new(file))),
                _ => Err(assemble::USAGE.into()),
            };
        }
        if command == "--assemble" {
            return assemble::run(args);
        }
        return Err(assemble::USAGE.into());
    }
    let artifact = compile()?;
    for (name, contract) in &artifact.sil_abi.contracts {
        println!(
            "{name} compiler-default bytecode: {} bytes",
            contract.compiled.bytecode.len()
        );
    }
    scenario(&artifact)
}

#[cfg(test)]
#[path = "receive_vault/tests.rs"]
mod tests;
