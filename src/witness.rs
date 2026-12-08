use super::{Coin, Result, build_contract, build_payment, contract_path, verify_budgeted};
use argent_runtime::{TxBuilder, state};
use kaspa_consensus_core::{
    Hash,
    tx::{ScriptPublicKey, TransactionOutpoint},
};
use kaspa_ots_chain::{
    Spend,
    ots::{KOC1_MESSAGE_DOMAIN, Signature, VaultSalt, Word},
};
use serde::Deserialize;
use std::{fs, path::Path};

#[derive(Deserialize)]
struct SignedPayment {
    message_domain: Option<String>,
    guard: String,
    vault_salt: String,
    previous: String,
    sig_salt: String,
    proof: String,
    spend: PaymentFields,
}

#[derive(Deserialize)]
struct PaymentFields {
    txid: String,
    index: u32,
    input_value: u64,
    change: u64,
    payment: u64,
    payment_spk: String,
}

fn word(s: &str) -> Result<Word> {
    let mut field = [0; 32];
    hex::decode_to_slice(s, &mut field)?;
    Ok(field)
}

/// Assemble from public witness material. The caller supplies the historical
/// covenant ID. UTXO existence and agreement with a node are external inputs.
pub(super) fn assemble(path: &Path, covenant_id: &str) -> Result<()> {
    let bytes = fs::read(path)?;
    let signed: SignedPayment =
        serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))?;
    match signed.message_domain.as_deref() {
        Some(KOC1_MESSAGE_DOMAIN) => {}
        None => {
            return Err(
                "missing message_domain. Use revision eea0298 for a legacy signed payment".into(),
            );
        }
        Some(_) => return Err("expected a KOC1/msg signed payment".into()),
    }
    let fields = signed.spend;
    let spend = Spend {
        txid: word(&fields.txid)?,
        index: fields.index,
        input_value: fields.input_value,
        previous: word(&signed.previous)?,
        change: fields.change,
        payment: fields.payment,
        payment_spk: hex::decode(fields.payment_spk)?,
    };
    spend.transcript()?;
    let version = u16::from_be_bytes(spend.payment_spk[..2].try_into()?);
    let to = ScriptPublicKey::from_vec(version, spend.payment_spk[2..].to_vec());
    let guard = word(&signed.guard)?;
    let vault_salt: VaultSalt = hex::FromHex::from_hex(&signed.vault_salt)?;
    let artifact = build_contract(&contract_path())?;
    let builder = TxBuilder::new(&artifact)?;
    let utxo = builder.covenant_utxo(
        "Vault",
        state! { guard: guard, vault_salt: vault_salt },
        spend.input_value,
        0,
        false,
        Some(Hash::from_bytes(word(covenant_id)?)),
    )?;
    let coin = Coin {
        point: TransactionOutpoint::new(Hash::from_bytes(spend.txid), spend.index),
        utxo,
        guard,
        vault_salt,
    };
    let signature = Signature {
        sig_salt: word(&signed.sig_salt)?,
        proof: hex::decode(signed.proof)?,
    };
    let payment = build_payment(&builder, coin, &spend, to, signature)?;
    let units = verify_budgeted(&payment.tx, std::slice::from_ref(&payment.spent))?;
    serde_json::to_writer(
        std::io::stdout().lock(),
        &serde_json::json!({
            "txid": payment.tx.id().to_string(), "script_units": units,
            "fee_sompi": spend.input_value - spend.change - spend.payment,
            "assumed_utxo": payment.spent, "transaction": payment.tx,
        }),
    )?;
    println!();
    Ok(())
}
