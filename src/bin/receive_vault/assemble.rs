//! Offline assembly from a journaled KOC2 intent and observed UTXO metadata.

use super::*;
use kaspa_consensus_core::constants::MAX_SOMPI;
use kaspa_ots_chain::ots::KOC2_MESSAGE_DOMAIN;
use serde::Deserialize;

pub(super) const USAGE: &str = "receive-vault [--inbox-demo [--request-out FILE] | --assemble SIGNED_JSON TXID INDEX CURRENT_VALUE [RECEIVER_TXID RECEIVER_INDEX RECEIVER_VALUE RECEIVER_GUARD RECEIVER_VAULT_SALT RECEIVER_MIN_RECEIVE]]";

#[derive(Deserialize)]
struct WalletSignature {
    profile: String,
    message_domain: Option<String>,
    covenant_id: String,
    guard: String,
    vault_salt: String,
    previous: String,
    min_receive: u64,
    payment: u64,
    allowance: u64,
    mode: String,
    destination: String,
    sig_salt: String,
    proof: String,
}

fn word(s: &str) -> Result<Word> {
    let mut result = [0; 32];
    hex::decode_to_slice(s, &mut result)?;
    Ok(result)
}

impl WalletSignature {
    fn intent(self) -> Result<Intent> {
        // Some legacy jobs already used the current display name.
        match self.message_domain.as_deref() {
            Some(KOC2_MESSAGE_DOMAIN) if self.profile == "KOC2" => {}
            None => {
                return Err(
                    "missing message_domain. Use revision eea0298 for a legacy signed payment"
                        .into(),
                );
            }
            _ => return Err("expected a KOC2 wallet signature in the KOC2/msg domain".into()),
        }
        let fields = Pay {
            covenant_id: word(&self.covenant_id)?,
            guard: word(&self.guard)?,
            previous: word(&self.previous)?,
            min_receive: self.min_receive,
            payment: self.payment,
            allowance: self.allowance,
            mode: match self.mode.as_str() {
                "direct" => Mode::Direct,
                "receipt" => Mode::Receipt,
                "credit" => Mode::Credit,
                _ => return Err("unknown KOC2 mode".into()),
            },
            destination: hex::decode(self.destination)?,
        };
        fields.transcript()?;
        Ok(Intent {
            fields,
            signature: Signature {
                sig_salt: word(&self.sig_salt)?,
                proof: hex::decode(self.proof)?,
            },
        })
    }
}

/// Recreate the program expected at an outpoint under the supplied state.
/// Only a node can establish that it is currently unspent and has these fields.
fn observed_vault(
    builder: &TxBuilder<'_>,
    location: &[String],
    cid: Word,
    guard: Word,
    vault_salt: &str,
    min_receive: u64,
) -> Result<Vault> {
    let [txid, index, value] = location else {
        return Err(USAGE.into());
    };
    let amount = value.parse::<u64>()?;
    if !(1..=MAX_SOMPI).contains(&amount)
        || !(1..=MAX_SOMPI).contains(&min_receive)
        || guard == [0; 32]
    {
        return Err("invalid observed vault amount, guard or receive threshold".into());
    }
    let point = TransactionOutpoint::new(Hash::from_bytes(word(txid)?), index.parse()?);
    let cid = Hash::from_bytes(cid);
    let min_receive = i64::try_from(min_receive)?;
    let vault_salt: VaultSalt = hex::FromHex::from_hex(vault_salt)?;
    let utxo = builder.covenant_utxo(
        VAULT,
        state! { guard: guard, vault_salt: vault_salt, min_receive: min_receive },
        amount,
        0,
        false,
        Some(cid),
    )?;
    Ok(Vault {
        output: CovenantOutput {
            index: point.index,
            outpoint: point,
            covenant_id: cid,
            utxo,
        },
        guard,
        vault_salt,
        min_receive,
    })
}

pub(super) fn run(args: &[String]) -> Result<()> {
    if args.len() != 4 && args.len() != 10 {
        return Err(USAGE.into());
    }
    let payload = std::fs::read(&args[0])?;
    let signed: WalletSignature =
        serde_json::from_slice(payload.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&payload))?;
    let vault_salt = signed.vault_salt.clone();
    let intent = signed.intent()?;
    // Concurrent assemblers must not read each other's partially written artifacts.
    let scratch = tempfile::tempdir()?;
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("contracts/receive_vault.ag");
    let artifact = argent::build_file(source, scratch.path())?;
    let builder = TxBuilder::new(&artifact)?;
    let sender = observed_vault(
        &builder,
        &args[1..4],
        intent.fields.covenant_id,
        intent.fields.guard,
        &vault_salt,
        intent.fields.min_receive,
    )?;
    let tx = if intent.fields.mode == Mode::Credit {
        if args.len() != 10 {
            return Err("credit additionally requires the current receiver outpoint, balance, guard, vault salt and threshold".into());
        }
        let receiver = observed_vault(
            &builder,
            &args[4..7],
            intent.fields.destination.as_slice().try_into()?,
            word(&args[7])?,
            &args[8],
            args[9].parse()?,
        )?;
        if sender.output.outpoint == receiver.output.outpoint {
            return Err("sender and receiver must spend distinct outpoints".into());
        }
        if sender.output.utxo.amount + receiver.output.utxo.amount > MAX_SOMPI {
            return Err("combined observed balances exceed Kaspa supply".into());
        }
        build_batch(&builder, &[Leg::credit(&sender, &intent, &receiver)], None)?
    } else {
        if args.len() != 4 {
            return Err(
                "direct and receipt payments take only the sender outpoint and balance".into(),
            );
        }
        build_batch(&builder, &[Leg::payment(&sender, &intent)], None)?
    };
    let calc = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
    let masses = calc.calc_non_contextual_masses(&tx.tx);
    let floor = masses.normalized_max(&MAINNET_PARAMS.block_mass_limits.cofactors()) * 100;
    serde_json::to_writer(
        std::io::stdout().lock(),
        &serde_json::json!({
            "txid": tx.tx.id().to_string(), "assumed_utxo": tx.entries[0], "assumed_inputs": tx.entries,
            "script_units": tx.units[0], "input_script_units": tx.units, "fee_sompi": intent.fields.allowance,
            "default_relay_fee_floor_sompi": floor, "transaction": tx.tx,
        }),
    )?;
    println!();
    Ok(())
}
