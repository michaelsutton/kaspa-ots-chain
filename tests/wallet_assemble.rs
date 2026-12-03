use std::{error::Error, fs, process::Command};

use kaspa_consensus_core::tx::{Transaction, UtxoEntry};
use serde_json::Value;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn json_output(cmd: &mut Command) -> Result<Value> {
    let output = cmd.output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[test]
fn wallet_signature_assembles_offline_and_detects_a_modified_proof() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let wallet = tmp.path().join("chain.wallet");
    let signed_path = tmp.path().join("signed.json");
    let wallet_exe = env!("CARGO_BIN_EXE_chain-wallet");
    let assemble_exe = env!("CARGO_BIN_EXE_kaspa-ots-chain");
    let covenant_id = "44".repeat(32);
    let source = "11".repeat(32);
    let recipient = "00002079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac";
    let initialized = json_output(Command::new(wallet_exe).arg("init").arg(&wallet).arg("2"))?;
    let current = initialized["head"].as_str().ok_or("missing wallet head")?;
    let mut signed = json_output(Command::new(wallet_exe).arg("sign").arg(&wallet).args([
        current,
        &source,
        "4294967295",
        "20000000000",
        "18950000000",
        "1000000000",
        recipient,
    ]))?;
    assert_eq!(signed["spend"]["index"].as_u64(), Some(u32::MAX.into()));
    assert_eq!(signed["message_domain"], "KOC1/msg");
    fs::write(&signed_path, serde_json::to_vec(&signed)?)?;
    let invocation = || {
        let mut cmd = Command::new(assemble_exe);
        cmd.arg("--assemble").arg(&signed_path).arg(&covenant_id);
        cmd
    };
    let assembled = json_output(&mut invocation())?;
    let tx: Transaction = serde_json::from_value(assembled["transaction"].clone())?;
    let utxo: UtxoEntry = serde_json::from_value(assembled["assumed_utxo"].clone())?;
    assert_eq!(assembled["txid"], tx.id().to_string());
    assert_eq!(tx.inputs[0].previous_outpoint.index, u32::MAX);
    assert_eq!(
        tx.inputs[0].previous_outpoint.transaction_id.to_string(),
        source
    );
    assert_eq!(tx.outputs[0].value, 18_950_000_000);
    assert_eq!(tx.outputs[1].value, 1_000_000_000);
    assert_eq!(utxo.amount, 20_000_000_000);
    assert_eq!(
        utxo.covenant_id.ok_or("missing covenant ID")?.to_string(),
        covenant_id
    );
    assert!(assembled["script_units"].as_u64().ok_or("missing meter")? > 0);
    assert_eq!(assembled["fee_sompi"], 50_000_000);

    let mut legacy = signed.clone();
    legacy.as_object_mut().unwrap().remove("message_domain");
    fs::write(&signed_path, serde_json::to_vec(&legacy)?)?;
    let rejected = invocation().output()?;
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("eea0298"));

    let mut proof = hex::decode(signed["proof"].as_str().ok_or("missing proof")?)?;
    proof[32] ^= 1;
    signed["proof"] = hex::encode(proof).into();
    fs::write(&signed_path, serde_json::to_vec(&signed)?)?;
    let rejected = invocation().output()?;
    assert!(!rejected.status.success(), "modified proof was accepted");
    assert!(
        rejected.stdout.is_empty(),
        "a rejected proof produced transaction JSON"
    );
    Ok(())
}
