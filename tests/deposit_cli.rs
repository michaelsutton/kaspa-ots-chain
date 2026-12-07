use std::{error::Error, fs, process::Command};

use kaspa_consensus_core::{
    hashing::{
        sighash::{SigHashReusedValuesUnsync, calc_schnorr_signature_hash},
        sighash_type::SIG_HASH_ALL,
    },
    sign::sign_input,
    tx::{PopulatedTransaction, Transaction, UtxoEntry},
};
use serde_json::Value;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn inbox(args: &[&str]) -> Result<Value> {
    let output = Command::new(env!("CARGO_BIN_EXE_deposit-inbox"))
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[test]
fn published_inbox_address_vector_survives_compiler_and_sdk_updates() -> Result<()> {
    let id = "42".repeat(32);
    let info = inbox(&["address", "testnet-10", &id])?;
    assert_eq!(
        info["address"],
        "kaspatest:pzrfmwpfc6yl2elhzxz6ux4c8setck4j50helmsjygyaxaczs5ew2wnla5l4p"
    );
    assert_eq!(
        info["script_public_key"],
        "0000aa20869db829c689f567f71185ae1ab83c32bc5ab2a3ef9fee122209d377028532e587"
    );
    assert!(inbox(&["address", "testnet-10", &"00".repeat(32)]).is_err());
    Ok(())
}

#[test]
fn ordinary_address_and_detached_sponsor_signature_complete_the_documented_flow() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("sweep.json");
    let demo = Command::new(env!("CARGO_BIN_EXE_receive-vault"))
        .args(["--inbox-demo", "--request-out"])
        .arg(&path)
        .output()?;
    assert!(
        demo.status.success(),
        "{}",
        String::from_utf8_lossy(&demo.stderr)
    );
    let fixture: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let id = fixture["vault_id"].as_str().ok_or("missing vault id")?;
    let address = inbox(&["address", "testnet", id])?;
    let mainnet = inbox(&["address", "mainnet", id])?;
    assert!(
        address["address"]
            .as_str()
            .unwrap()
            .starts_with("kaspatest:")
    );
    assert!(mainnet["address"].as_str().unwrap().starts_with("kaspa:"));
    assert_eq!(address["script_public_key"], mainnet["script_public_key"]);
    assert!(String::from_utf8(demo.stdout)?.contains(address["address"].as_str().unwrap()));

    let file = path.to_str().ok_or("invalid fixture path")?;
    let request = inbox(&["request", "testnet", file])?;
    let unsigned: Transaction = serde_json::from_value(request["transaction"].clone())?;
    let entries: Vec<UtxoEntry> = serde_json::from_value(request["spent_utxos"].clone())?;
    let sponsor = request["sponsor_input"]
        .as_u64()
        .ok_or("missing sponsor index")? as usize;
    assert_eq!(sponsor, 2);
    let populated = PopulatedTransaction::new(&unsigned, entries);
    let digest = calc_schnorr_signature_hash(
        &populated,
        sponsor,
        SIG_HASH_ALL,
        &SigHashReusedValuesUnsync::new(),
    );
    assert_eq!(request["sighash"], hex::encode(digest.as_bytes()));
    // This is the disposable public keypair used to fund the offline demo only.
    let mut fixture_key = [0; 32];
    fixture_key[31] = 1;
    let unlock = sign_input(&populated, sponsor, &fixture_key, SIG_HASH_ALL);
    let detached = hex::encode(&unlock[1..65]);
    let reply = inbox(&["finalize", "testnet", file, &detached])?;
    assert_eq!(reply["meets_default_relay_fee"], true);
    let completed: Transaction = serde_json::from_value(reply["transaction"].clone())?;
    assert_eq!(completed.inputs[2].signature_script, unlock);
    assert_eq!(completed.outputs, unsigned.outputs);
    assert_eq!(completed.outputs[0].value, 19_500_000_000);
    assert!(inbox(&["finalize", "testnet", file, &"00".repeat(64)]).is_err());

    // A changed fee produces a different sponsor change output and demands a new signature.
    let modified_path = directory.path().join("bumped.json");
    let mut modified = fixture;
    modified["fee"] = 75_000_000.into();
    fs::write(&modified_path, serde_json::to_vec(&modified)?)?;
    let bumped = modified_path.to_str().ok_or("invalid fixture path")?;
    assert_ne!(
        inbox(&["request", "testnet", bumped])?["sighash"],
        request["sighash"]
    );
    assert!(inbox(&["finalize", "testnet", bumped, &detached]).is_err());
    Ok(())
}
