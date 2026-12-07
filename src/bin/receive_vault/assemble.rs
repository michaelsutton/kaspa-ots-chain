//! Offline assembly from a journaled KOC2 intent and observed UTXO metadata.

use super::*;
use kaspa_ots_chain::{deposit_inbox::deposit_builder, ots::KOC2_MESSAGE_DOMAIN};
use serde::Deserialize;

pub(super) const USAGE: &str = "receive-vault [--inbox-demo [--request-out FILE] | --assemble SIGNED_JSON TXID INDEX CURRENT_VALUE [RECEIVER_TXID RECEIVER_INDEX RECEIVER_VALUE RECEIVER_GUARD RECEIVER_MIN_RECEIVE] [--inbox COINS.json]]";

#[derive(Deserialize)]
struct WalletSignature {
    profile: String,
    message_domain: Option<String>,
    covenant_id: String,
    guard: String,
    previous: String,
    min_receive: u64,
    payment: u64,
    allowance: u64,
    mode: String,
    destination: String,
    salt: String,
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
                salt: word(&self.salt)?,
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
    let utxo = builder.covenant_utxo(
        VAULT,
        state! { guard: guard, min_receive: min_receive },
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
        min_receive,
    })
}

pub(super) fn run(args: &[String]) -> Result<()> {
    let (args, inbox): (_, Vec<Coin>) = match args {
        [fields @ .., flag, path] if flag == "--inbox" => {
            let json = std::fs::read(path)?;
            let coins: Vec<Coin> =
                serde_json::from_slice(json.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&json))?;
            if !(1..=4).contains(&coins.len()) {
                return Err("--inbox requires a JSON array of one to four Inbox coins".into());
            }
            (fields, coins)
        }
        _ => (args, Vec::new()),
    };
    if args.len() != 4 && args.len() != 9 {
        return Err(USAGE.into());
    }
    let payload = std::fs::read(&args[0])?;
    let signed: WalletSignature =
        serde_json::from_slice(payload.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&payload))?;
    let intent = signed.intent()?;
    // Concurrent assemblers must not read each other's partially written artifacts.
    let scratch = tempfile::tempdir()?;
    let contracts = Path::new(env!("CARGO_MANIFEST_DIR")).join("contracts");
    let artifact = argent::build_file(
        contracts.join("receive_vault.ag"),
        scratch.path().join("vault"),
    )?;
    let inbox_artifact;
    let builder = if inbox.is_empty() {
        TxBuilder::new(&artifact)?
    } else {
        inbox_artifact = argent::build_file(
            contracts.join("deposit_inbox.ag"),
            scratch.path().join("inbox"),
        )?;
        deposit_builder(&artifact, &inbox_artifact)?
    };
    let sender = observed_vault(
        &builder,
        &args[1..4],
        intent.fields.covenant_id,
        intent.fields.guard,
        intent.fields.min_receive,
    )?;
    let receiver = if intent.fields.mode == Mode::Credit {
        if args.len() != 9 {
            return Err("credit additionally requires the current receiver outpoint, balance, guard and threshold".into());
        }
        let receiver = observed_vault(
            &builder,
            &args[4..7],
            intent.fields.destination.as_slice().try_into()?,
            word(&args[7])?,
            args[8].parse()?,
        )?;
        if sender.output.outpoint == receiver.output.outpoint {
            return Err("sender and receiver must spend distinct outpoints".into());
        }
        if sender.output.utxo.amount + receiver.output.utxo.amount > MAX_SOMPI {
            return Err("combined observed balances exceed Kaspa supply".into());
        }
        Some(receiver)
    } else {
        if args.len() != 4 {
            return Err(
                "direct and receipt payments take only the sender outpoint and balance".into(),
            );
        }
        None
    };
    let leg = Leg {
        sender: &sender,
        intent: &intent,
        receiver: receiver.as_ref(),
        inbox: &inbox,
    };
    let tx = build_batch(&builder, &[leg], None)?;
    let vault_input = inbox.len();
    let calc = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
    let masses = calc.calc_non_contextual_masses(&tx.tx);
    let floor = masses.normalized_max(&MAINNET_PARAMS.block_mass_limits.cofactors()) * 100;
    serde_json::to_writer(
        std::io::stdout().lock(),
        &serde_json::json!({
            "txid": tx.tx.id().to_string(), "assumed_utxo": tx.entries[vault_input], "assumed_inputs": tx.entries,
            "script_units": tx.units[vault_input], "input_script_units": tx.units, "fee_sompi": intent.fields.allowance,
            "default_relay_fee_floor_sompi": floor, "transaction": tx.tx,
        }),
    )?;
    println!();
    Ok(())
}
