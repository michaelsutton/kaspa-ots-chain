//! Derive an ordinary receive address, request a detached fee signature, and
//! finalize its sweep. All node and signing-wallet data are supplied offline.

use std::{cell::OnceCell, error::Error, fs, io, path::Path};

use argent_runtime::{InputSigScript, TxBuilder};
use kaspa_chain_ots::deposit_inbox::{
    DepositBuilder, Sweep, deposit_address, deposit_builder, deposit_script,
};
use kaspa_consensus_core::{
    config::params::Params,
    hashing::{
        sighash::{SigHashReusedValuesUnsync, calc_schnorr_signature_hash},
        sighash_type::SIG_HASH_ALL,
    },
    mass::{MassCalculator, transaction_estimated_serialized_size},
    network::NetworkType,
};
use kaspa_txscript::{script_builder::ScriptBuilder, script_class::ScriptClass};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const USAGE: &str = "deposit-inbox address NETWORK VAULT_ID\ndeposit-inbox request NETWORK SWEEP.json\ndeposit-inbox finalize NETWORK SWEEP.json SCHNORR_SIGNATURE_HEX\nNETWORK: mainnet | testnet-10 | devnet | simnet";

fn request_signature(
    builder: &DepositBuilder<'_>,
    params: &Params,
    sweep: &Sweep,
) -> Result<Value> {
    // The Argent callback receives exactly the populated transaction it would
    // ask a live wallet to sign. Stop at that boundary for an offline wallet.
    // In Kaspa v1 the Schnorr sighash excludes witnesses, compute commitments
    // and storage mass. The measured values set during finalization therefore
    // preserve this digest; Sweep::build verifies the final sponsor signature.
    let request = OnceCell::new();
    let credited = sweep.credited()?;
    let pause = InputSigScript::try_with_transaction(|tx, index| {
        let sighash = calc_schnorr_signature_hash(
            &tx.as_verifiable(),
            index,
            SIG_HASH_ALL,
            &SigHashReusedValuesUnsync::new(),
        );
        let packet = json!({
            "network": params.net.to_string(),
            "vault_id": sweep.target.covenant_id,
            "sponsor_input": index,
            "sighash": sighash,
            "sighash_type": "ALL",
            "spent_utxos": tx.entries,
            "transaction": tx.tx,
            "fee": sweep.fee,
            "top_up": sweep.top_up,
            "credited": credited,
        });
        request
            .set(packet)
            .map_err(|_| io::Error::other("sponsor signing callback repeated"))?;
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "waiting for detached sponsor signature",
        ))
    });
    let result = sweep.build(builder, params, pause);
    if let Some(packet) = request.into_inner() {
        return Ok(packet);
    }
    result?;
    Err("builder did not request a sponsor signature".into())
}

fn run(args: &[String]) -> Result<Value> {
    let [command, network, value, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let network: NetworkType = match network.as_str() {
        "testnet-10" => NetworkType::Testnet,
        name => name.parse()?,
    };
    let params = Params::from(network);
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("contracts");
    let scratch = tempfile::tempdir()?;
    let inbox = argent::build_file(root.join("deposit_inbox.ag"), scratch.path().join("inbox"))?;
    if command == "address" && rest.is_empty() {
        let builder = TxBuilder::new(&inbox)?;
        let id = value.parse()?;
        let address = deposit_address(&builder, id, network.into())?;
        return Ok(json!({
            "network": params.net.to_string(), "vault_id": id, "address": address.to_string(),
            "script_public_key": deposit_script(&builder, id)?,
        }));
    }
    if !matches!(
        (command.as_str(), rest),
        ("request", []) | ("finalize", [_])
    ) {
        return Err(USAGE.into());
    }
    let file = fs::read(value)?;
    let sweep: Sweep = serde_json::from_slice(file.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&file))?;
    if ScriptClass::from_script(&sweep.sponsor.utxo.script_public_key) != ScriptClass::PubKey {
        return Err("detached sponsor signing requires an ordinary Kaspa Schnorr P2PK coin".into());
    }
    let vault = argent::build_file(root.join("receive_vault.ag"), scratch.path().join("vault"))?;
    let builder = deposit_builder(&vault, &inbox)?;
    if command == "request" {
        return request_signature(&builder, &params, &sweep);
    }
    let mut signature = [0u8; 65];
    hex::decode_to_slice(&rest[0], &mut signature[..64])?;
    signature[64] = SIG_HASH_ALL.to_u8();
    let mut push = ScriptBuilder::new();
    let unlock = push.add_data(&signature)?.script().to_vec();
    let tx = sweep.build(&builder, &params, unlock.into())?;
    let mass = MassCalculator::new_with_consensus_params(&params).calc_non_contextual_masses(&tx);
    let relay_floor = mass.normalized_max(&params.block_mass_limits.cofactors()) * 100;
    Ok(json!({
        "network": params.net.to_string(), "txid": tx.id(), "transaction": tx,
        "fee": sweep.fee, "top_up": sweep.top_up, "credited": sweep.credited()?,
        "estimated_tx_bytes": transaction_estimated_serialized_size(&tx),
        "compute_mass": mass.compute_mass, "transient_mass": mass.transient_mass,
        "storage_mass": tx.storage_mass(),
        "default_relay_fee_floor": relay_floor, "meets_default_relay_fee": sweep.fee >= relay_floor,
    }))
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if matches!(args.as_slice(), [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(&run(&args)?)?);
    Ok(())
}
