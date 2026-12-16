//! Offline covenant demonstration. All funding, secrets and UTXOs are fixtures.

#[path = "../bench/lamport.rs"]
mod lamport;
mod witness;

use std::{
    error::Error,
    path::{Path, PathBuf},
};

use argent_runtime::{
    Artifact, CovenantOutput, EntryCall, InputSigScript, TxBuilder, TxContext, args, state,
};
use kaspa_addresses::{Address, Prefix, Version};
use kaspa_consensus_core::{
    config::params::MAINNET_PARAMS,
    hashing::{sighash::SigHashReusedValuesUnsync, sighash_type::SIG_HASH_ALL},
    mass::{MassCalculator, transaction_estimated_serialized_size},
    sign::sign_input,
    tx::{
        CovenantBinding, PopulatedTransaction, ScriptPublicKey, Transaction, TransactionId,
        TransactionOutpoint, UtxoEntry,
    },
};
use kaspa_ots_chain::{
    Spend,
    ots::{Signature, SigningKey, VaultSalt, Word, link},
};
use kaspa_txscript::{
    EngineCtx, EngineFlags, TxScriptEngine, caches::Cache, covenants::CovenantsContext,
    p2sh_sig_scanner, pay_to_address_script, script_class::ScriptClass,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const INITIAL_VALUE: u64 = 20_000_000_000;
const PAYMENT: u64 = 1_000_000_000;
const FEE: u64 = 50_000_000;
const VAULT: &str = "Vault";
const VAULT_SALT: VaultSalt = [0x4c; 16];

#[cfg_attr(test, derive(Clone))]
struct Coin {
    point: TransactionOutpoint,
    utxo: UtxoEntry,
    guard: Word,
    vault_salt: VaultSalt,
}

struct Payment {
    tx: Transaction,
    spent: UtxoEntry,
}

fn contract_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("contracts/chain_vault.ag")
}

fn build_contract(source: &Path) -> Result<Artifact> {
    // Compiling writes the inspectable Silverscript source and portable artifact.
    let build = Path::new(env!("CARGO_MANIFEST_DIR")).join("build");
    let out = if source.canonicalize()? == contract_path().canonicalize()? {
        build.join("vault")
    } else {
        let digest = blake3::hash(&std::fs::read(source)?);
        build.join("variants").join(digest.to_hex().as_str())
    };
    Ok(argent::build_file(source, out)?)
}

fn destination() -> ScriptPublicKey {
    // Published secp256k1 generator x coordinate. Anyone knows this demo key.
    let key = hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
        .expect("fixture has valid hex");
    pay_to_address_script(&Address::new(Prefix::Testnet, Version::PubKey, &key))
}

fn initial_coin(builder: &TxBuilder<'_>, guard: Word) -> Result<Coin> {
    // Only this ordinary funding UTXO is synthetic. Argent computes the KIP-20
    // genesis binding from its outpoint and the actual compiled vault output.
    let point = TransactionOutpoint::new(TransactionId::from_bytes([0x71; 32]), 7);
    let funding = UtxoEntry::new(INITIAL_VALUE + FEE, destination(), 1, false, None);
    let unlock = InputSigScript::with_transaction(|tx, index| {
        let mut public_demo_secret = [0; 32];
        public_demo_secret[31] = 1;
        sign_input(
            &tx.as_verifiable(),
            index,
            &public_demo_secret,
            SIG_HASH_ALL,
        )
    });
    let context = TxContext::new()
        .input(point, funding.clone(), unlock, 0)
        .actor_genesis_output(
            0,
            "launch::vault",
            VAULT,
            state! { guard: guard, vault_salt: VAULT_SALT },
            INITIAL_VALUE,
        );
    let mut launch = builder.build(&context)?;
    commit_storage_mass(&mut launch, &funding)?;
    verify_budgeted(&launch, &[funding])?;
    Coin::from_output(&launch, guard)
}

impl Coin {
    fn from_output(tx: &Transaction, guard: Word) -> Result<Self> {
        let output = CovenantOutput::from_tx(tx, 0)?;
        Ok(Self {
            point: output.outpoint,
            utxo: output.utxo,
            guard,
            vault_salt: VAULT_SALT,
        })
    }
}

fn fixture_spend(coin: &Coin, previous: Word, to: &ScriptPublicKey) -> Result<Spend> {
    let change = coin
        .utxo
        .amount
        .checked_sub(PAYMENT + FEE)
        .ok_or("insufficient funds")?;
    // Matches Kaspa VM SpkEncoding: two big-endian version bytes, then program.
    let payment_spk = to
        .version()
        .to_be_bytes()
        .into_iter()
        .chain(to.script().iter().copied())
        .collect();
    Ok(Spend {
        txid: coin.point.transaction_id.as_bytes(),
        index: coin.point.index,
        input_value: coin.utxo.amount,
        previous,
        change,
        payment: PAYMENT,
        payment_spk,
    })
}

fn pay(builder: &TxBuilder<'_>, coin: Coin, key: SigningKey, previous: Word) -> Result<Payment> {
    let to = destination();
    let spend = fixture_spend(&coin, previous, &to)?;
    let signature = key.sign(&spend.transcript()?);
    build_payment(builder, coin, &spend, to, signature)
}

fn build_payment(
    builder: &TxBuilder<'_>,
    coin: Coin,
    spend: &Spend,
    to: ScriptPublicKey,
    sig: Signature,
) -> Result<Payment> {
    let call = EntryCall::new("pay").args(args![spend.previous, sig.sig_salt, sig.proof]);
    build_call(builder, coin, spend, to, call)
}

fn build_call(
    builder: &TxBuilder<'_>,
    coin: Coin,
    spend: &Spend,
    to: ScriptPublicKey,
    call: EntryCall<'_>,
) -> Result<Payment> {
    let covenant_id = coin.utxo.covenant_id.ok_or("missing fixture covenant ID")?;
    let context = TxContext::new()
        .actor_input(
            VAULT,
            state! { guard: coin.guard, vault_salt: coin.vault_salt },
            call,
            coin.point,
            coin.utxo.clone(),
            0,
        )
        .actor_output(
            VAULT,
            state! { guard: spend.previous, vault_salt: coin.vault_salt },
            CovenantBinding::new(0, covenant_id),
            spend.change,
        )
        .output(to, None, spend.payment);
    let mut tx = builder.build(&context)?;
    commit_storage_mass(&mut tx, &coin.utxo)?;
    Ok(Payment {
        tx,
        spent: coin.utxo,
    })
}

fn commit_storage_mass(tx: &mut Transaction, spent: &UtxoEntry) -> Result<()> {
    let calculator = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
    let populated = PopulatedTransaction::new(tx, vec![spent.clone()]);
    let contextual = calculator
        .calc_contextual_masses(&populated)
        .ok_or("invalid storage mass")?;
    if contextual.storage_mass > MAINNET_PARAMS.block_mass_limits.storage {
        return Err("transaction exceeds the mainnet storage mass limit".into());
    }
    tx.set_storage_mass(contextual.storage_mass);
    tx.finalize();
    Ok(())
}

/// Run the real P2SH spend with its declared budget, including witness decoding.
fn verify_budgeted(tx: &Transaction, entries: &[UtxoEntry]) -> Result<u64> {
    let input = tx.inputs.first().ok_or("missing input")?;
    if tx.inputs.len() != entries.len() {
        return Err("one populated UTXO required per input".into());
    }
    let cache = Cache::new(0);
    let reused = SigHashReusedValuesUnsync::new();
    let populated = PopulatedTransaction::new(tx, entries.to_vec());
    let covenants = CovenantsContext::from_tx(&populated)?;
    let context = EngineCtx::new(&cache)
        .with_reused(&reused)
        .with_covenants_ctx(&covenants);
    let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
        &populated,
        input,
        0,
        &entries[0],
        context,
        EngineFlags::default(),
        input.compute_commit.allowed_script_units(),
    );
    vm.execute()?;
    Ok(vm.used_script_units().0)
}

fn report(label: &str, payment: &Payment) -> Result<()> {
    let tx = &payment.tx;
    let vm_units = verify_budgeted(tx, std::slice::from_ref(&payment.spent))?;
    let calculator = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
    let mass = calculator.calc_non_contextual_masses(tx);
    let limits = MAINNET_PARAMS.block_mass_limits;
    if mass.compute_mass > limits.compute || mass.transient_mass > limits.transient {
        return Err("transaction exceeds a mainnet block mass limit".into());
    }
    let sigs = p2sh_sig_scanner(
        &tx.inputs[0].signature_script,
        &payment.spent.script_public_key,
    );
    let standard_outputs = tx
        .outputs
        .iter()
        .all(|out| ScriptClass::from_script(&out.script_public_key) != ScriptClass::NonStandard);
    let min_relay_fee = mass.normalized_max(&limits.cofactors()) * 100;
    let fee = payment.spent.amount - tx.outputs.iter().map(|out| out.value).sum::<u64>();
    if sigs > 15 || !standard_outputs || fee < min_relay_fee {
        return Err(
            "fixture exceeds default relay sigops or fails output-class or fee checks".into(),
        );
    }
    println!(
        "{label}  txid={}  input_script_bytes={}  estimated_tx_bytes={}  script_units={}  compute_budget={}  compute_mass={}  transient_mass={}  storage_mass={}  p2sh_sigops={}  relay_fee_floor_sompi={}  fee_sompi={}",
        tx.id(),
        tx.inputs[0].signature_script.len(),
        transaction_estimated_serialized_size(tx),
        vm_units,
        tx.inputs[0]
            .compute_commit
            .compute_budget()
            .ok_or("missing v1 budget")?,
        mass.compute_mass,
        mass.transient_mass,
        tx.storage_mass(),
        sigs,
        min_relay_fee,
        fee,
    );
    Ok(())
}

fn two_payments(artifact: &Artifact) -> Result<[Payment; 2]> {
    let builder = TxBuilder::new(artifact)?;
    let first = SigningKey::from_seed([0x11; 32]);
    let terminal = SigningKey::from_seed([0x22; 32]);
    let replacement = SigningKey::from_seed([0x33; 32]);
    let middle = link(VAULT_SALT, [0; 32], terminal.public_key());
    let head = link(VAULT_SALT, middle, first.public_key());
    let new_head = link(VAULT_SALT, [0; 32], replacement.public_key());
    let first_tx = pay(&builder, initial_coin(&builder, head)?, first, middle)?;
    let rollover_tx = pay(
        &builder,
        Coin::from_output(&first_tx.tx, middle)?,
        terminal,
        new_head,
    )?;
    Ok([first_tx, rollover_tx])
}

fn main() -> Result<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let (source, benchmark) = match args.as_slice() {
        [] => (contract_path(), false),
        [flag] if flag == "--lamport" => (
            Path::new(env!("CARGO_MANIFEST_DIR")).join("bench/lamport.ag"),
            true,
        ),
        [flag, path] if flag == "--contract" => (PathBuf::from(path), false),
        [flag, path, id] if flag == "--assemble" => {
            return witness::assemble(Path::new(path), id.to_str().ok_or("covenant ID must be hex")?);
        }
        _ => return Err("usage: kaspa-ots-chain [--contract PATH | --lamport | --assemble SIGNED_JSON COVENANT_ID]".into()),
    };
    let contract = build_contract(&source)?;
    let sil = contract
        .sil_abi
        .contracts
        .values()
        .next()
        .ok_or("missing compiled vault")?;
    println!("Vault redeem script: {} bytes", sil.compiled.bytecode.len());
    if benchmark {
        return lamport::run(&contract);
    }
    let [first, rollover] = two_payments(&contract)?;
    report("step 1", &first)?;
    report("step 2 (rollover)", &rollover)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaspa_consensus_core::Hash;
    use std::sync::OnceLock;

    fn artifact() -> &'static Artifact {
        static ARTIFACT: OnceLock<Artifact> = OnceLock::new();
        ARTIFACT.get_or_init(|| build_contract(&contract_path()).expect("compile the vault"))
    }

    #[test]
    fn checked_in_silverscript_matches_the_argent_compiler() -> Result<()> {
        artifact();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let generated = std::fs::read_to_string(root.join("build/vault/sil/Vault.sil"))?;
        let checked_in = std::fs::read_to_string(root.join("contracts/generated/Vault.sil"))?;
        assert_eq!(
            generated.replace("\r\n", "\n"),
            checked_in.replace("\r\n", "\n")
        );
        Ok(())
    }

    #[test]
    fn successor_spends_actual_output_and_terminal_key_rolls_over() -> Result<()> {
        let [first, rollover] = two_payments(artifact())?;
        assert_eq!(
            rollover.tx.inputs[0].previous_outpoint,
            TransactionOutpoint::new(first.tx.id(), 0)
        );
        report("step 1", &first)?;
        report("step 2 (rollover)", &rollover)?;
        Ok(())
    }

    #[test]
    fn vm_rejects_modified_signed_payments() -> Result<()> {
        let [paid, _] = two_payments(artifact())?;
        let entries = std::slice::from_ref(&paid.spent);
        verify_budgeted(&paid.tx, entries)?;
        type Mutation = (&'static str, fn(&mut Transaction));
        let edits: &[Mutation] = &[
            ("replay to a different transaction ID", |t| {
                t.inputs[0].previous_outpoint.transaction_id = Hash::from_bytes([9; 32])
            }),
            ("replay to a different output index", |t| {
                t.inputs[0].previous_outpoint.index += 1
            }),
            ("alter payment", |t| t.outputs[1].value -= 1),
            ("alter retained amount", |t| t.outputs[0].value -= 1),
            ("replace recipient", |t| {
                t.outputs[1].script_public_key = t.outputs[0].script_public_key.clone()
            }),
            ("replace successor script", |t| {
                t.outputs[0].script_public_key = t.outputs[1].script_public_key.clone()
            }),
            ("additional output", |t| {
                t.outputs.push(t.outputs[1].clone())
            }),
            ("reorder outputs", |t| t.outputs.swap(0, 1)),
            ("additional covenant binding", |t| {
                t.outputs[1].covenant = t.outputs[0].covenant
            }),
            ("malformed witness", |t| {
                t.inputs[0].signature_script.clear()
            }),
            ("change lock time", |t| t.lock_time = 1),
            ("change sequence", |t| t.inputs[0].sequence = 1),
            ("add payload", |t| t.payload = vec![1]),
            ("change gas", |t| t.gas = 1),
            ("change version", |t| t.version = 2),
            ("change subnetwork", |t| {
                t.subnetwork_id = kaspa_consensus_core::subnets::SubnetworkId::from_byte(3)
            }),
            ("insufficient compute budget", |t| {
                t.inputs[0].compute_commit = kaspa_consensus_core::mass::ComputeBudget(0).into()
            }),
        ];
        for (label, edit) in edits {
            let mut tx = paid.tx.clone();
            edit(&mut tx);
            assert!(verify_budgeted(&tx, entries).is_err(), "accepted {label}");
        }
        let mut wrong_utxo = paid.spent.clone();
        wrong_utxo.amount += 1;
        assert!(
            verify_budgeted(&paid.tx, &[wrong_utxo]).is_err(),
            "accepted wrong input value"
        );
        let mut extra_input = paid.tx.clone();
        let ordinary = UtxoEntry::new(1_000_000_000, destination(), 0, false, None);
        extra_input.inputs.push(TxBuilder::transaction_input(
            TransactionOutpoint::default(),
            Vec::new(),
        ));
        assert!(
            verify_budgeted(&extra_input, &[paid.spent, ordinary]).is_err(),
            "accepted additional input"
        );
        Ok(())
    }

    #[test]
    fn vm_rejects_malformed_and_reordered_proofs() -> Result<()> {
        let builder = TxBuilder::new(artifact())?;
        let previous = [0x31; 32];
        let key = SigningKey::from_seed([0x61; 32]);
        let coin = initial_coin(&builder, link(VAULT_SALT, previous, key.public_key()))?;
        let to = destination();
        let spend = fixture_spend(&coin, previous, &to)?;
        let sig = key.sign(&spend.transcript()?);
        type Mutation = (&'static str, fn(&mut Signature));
        let edits: &[Mutation] = &[
            ("short proof", |s| {
                s.proof.pop();
            }),
            ("long proof", |s| s.proof.push(0)),
            ("modified chain word", |s| s.proof[32] ^= 1),
            ("reordered chain words", |s| s.proof[..64].rotate_left(32)),
            ("modified salt", |s| s.sig_salt[0] ^= 1),
        ];
        for (label, edit) in edits {
            let mut changed = sig.clone();
            edit(&mut changed);
            assert!(
                build_payment(&builder, coin.clone(), &spend, to.clone(), changed).is_err(),
                "accepted {label}"
            );
        }
        Ok(())
    }

    #[test]
    fn vm_rejects_correct_chain_openings_when_the_digest_sum_is_wrong() -> Result<()> {
        let builder = TxBuilder::new(artifact())?;
        let seed = [0x68; 32];
        let previous = [0x72; 32];
        let public_key = SigningKey::from_seed(seed).public_key();
        let coin = initial_coin(&builder, link(VAULT_SALT, previous, public_key))?;
        let to = destination();
        let spend = fixture_spend(&coin, previous, &to)?;
        let transcript = spend.transcript()?;

        // Make an otherwise valid opening of this fresh fixture key for a
        // digest the production signer would reject. Use a public test salt.
        let (sig_salt, digits) = (0..=u8::MAX)
            .find_map(|trial| {
                let sig_salt = [trial; 32];
                let mut message = blake3::Hasher::new();
                message
                    .update(b"KOC1/msg")
                    .update(&sig_salt)
                    .update(&transcript);
                let digest = message.finalize();
                let digits: Vec<_> = digest
                    .as_bytes()
                    .iter()
                    .flat_map(|b| [b >> 4, b & 15])
                    .collect();
                (digits.iter().copied().map(u16::from).sum::<u16>() != 480)
                    .then_some((sig_salt, digits))
            })
            .ok_or("missing off-sum fixture")?;
        let mut proof = Vec::new();
        let mut recovered_key = blake3::Hasher::new();
        recovered_key.update(b"KOC1/pk");
        for (position, digit) in digits.into_iter().enumerate() {
            let mut start = blake3::Hasher::new_keyed(&seed);
            start.update(b"KOC1/start").update(&[position as u8]);
            let mut node = start.finalize();
            for _ in 0..digit {
                node = blake3::hash(node.as_bytes());
            }
            proof.extend_from_slice(node.as_bytes());
            for _ in digit..15 {
                node = blake3::hash(node.as_bytes());
            }
            recovered_key.update(node.as_bytes());
        }
        assert_eq!(*recovered_key.finalize().as_bytes(), public_key);
        let result = build_payment(&builder, coin, &spend, to, Signature { sig_salt, proof });
        let err = result
            .err()
            .ok_or("accepted off-sum openings with correct endpoints")?;
        assert!(
            matches!(
                err.downcast_ref::<argent_runtime::BuilderError>(),
                Some(argent_runtime::BuilderError::InputScript { .. })
            ),
            "{err}"
        );
        Ok(())
    }

    #[test]
    fn nonterminal_key_cannot_choose_a_different_guard() -> Result<()> {
        let builder = TxBuilder::new(artifact())?;
        let key = SigningKey::from_seed([0x54; 32]);
        let head = link(VAULT_SALT, [0x10; 32], key.public_key());
        assert!(pay(&builder, initial_coin(&builder, head)?, key, [0x20; 32]).is_err());
        let terminal = SigningKey::from_seed([0x55; 32]);
        let head = link(VAULT_SALT, [0; 32], terminal.public_key());
        let coin = initial_coin(&builder, head)?;
        let to = destination();
        let mut spend = fixture_spend(&coin, [1; 32], &to)?;
        let mut message = spend.transcript()?;
        // Bypass the signer's zero-guard validation to exercise the on-chain rule.
        message[48..80].fill(0);
        spend.previous = [0; 32];
        assert!(build_payment(&builder, coin, &spend, to, terminal.sign(&message)).is_err());
        Ok(())
    }

    // Regression for #4: a terminal key (guard G = link(0, pk)) must not be able to
    // spend with previous == G, which would re-install G and leave the spent one-time
    // key as the vault's sole authority. Honest rollover to a fresh head still works.
    #[test]
    fn terminal_key_cannot_reinstall_its_own_guard() -> Result<()> {
        let builder = TxBuilder::new(artifact())?;
        let pk = SigningKey::from_seed([0x8a; 32]).public_key();
        let guard = link([0; 32], pk);

        // Honest rollover: previous is a fresh head (!= guard) and is accepted.
        let fresh = link([0; 32], SigningKey::from_seed([0x8b; 32]).public_key());
        let honest = pay(
            &builder,
            initial_coin(&builder, guard)?,
            SigningKey::from_seed([0x8a; 32]),
            fresh,
        )?;
        verify_budgeted(&honest.tx, std::slice::from_ref(&honest.spent))?;

        // Re-installing the same guard (previous == guard) is now rejected.
        let coin = initial_coin(&builder, guard)?;
        assert!(
            pay(&builder, coin, SigningKey::from_seed([0x8a; 32]), guard).is_err(),
            "terminal key re-installed its own guard"
        );
        Ok(())
    }
}
