use kaspa_consensus_core::tx::{Transaction, UtxoEntry};
use serde_json::Value;
use std::{
    error::Error,
    fs,
    path::Path,
    process::{Command, Output, Stdio},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const RECIPIENT: &str = "00002079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac";

fn command(op: &str, wallet: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_chain-wallet"));
    c.arg(op).arg(wallet);
    c
}

fn decode(output: Output) -> Result<Value> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn refuses(output: Output, message: &str) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(message),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn signing_command(wallet: &Path, guard: &str, balance: &str, mode: &str) -> Command {
    let mut c = command("sign-v2", wallet);
    c.args([
        guard,
        &"77".repeat(32),
        "100000000",
        balance,
        "1000000000",
        "50000000",
        mode,
        RECIPIENT,
    ]);
    c
}

#[test]
fn v2_reserves_stable_terms_across_deposits_and_competing_processes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let wallet = dir.path().join("receive.wallet");
    let info = decode(command("init-v2", &wallet).arg("2").output()?)?;
    assert_eq!(info["profile"], "KOC2");
    let guard = info["head"].as_str().ok_or("missing head")?;
    refuses(
        signing_command(&wallet, guard, "1050000000", "direct").output()?,
        "positive vault change",
    );
    assert_eq!(
        decode(command("inspect", &wallet).output()?)?["bound"],
        false
    );

    let race = |mode| {
        signing_command(&wallet, guard, "20000000000", mode)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    };
    let direct = race("direct")?;
    let receipt = race("receipt")?;
    let direct = direct.wait_with_output()?;
    let receipt = receipt.wait_with_output()?;
    assert_ne!(direct.status.success(), receipt.status.success());
    let (mode, success, losing) = if direct.status.success() {
        ("direct", direct, receipt)
    } else {
        ("receipt", receipt, direct)
    };
    refuses(losing, "different spend");
    let signed = decode(success)?;
    assert_eq!(signed["mode"], mode);
    assert_eq!(signed["profile"], "KOC2");
    assert_eq!(signed["destination"], RECIPIENT);
    assert_eq!(signed["covenant_id"], "77".repeat(32));
    assert_eq!(signed["min_receive"], 100000000);
    assert_eq!(signed["allowance"], 50000000);
    assert_eq!(
        decode(signing_command(&wallet, guard, "22000000000", mode).output()?)?,
        signed
    );
    assert_eq!(
        decode(command("inspect", &wallet).output()?)?["bound"],
        true
    );
    assert_eq!(
        signed["proof"].as_str().ok_or("missing proof")?.len(),
        kaspa_ots_chain::ots::PROOF_BYTES * 2
    );

    let next_guard = signed["previous"]
        .as_str()
        .ok_or("missing successor guard")?;
    let next_wallet = dir.path().join("next.wallet");
    let next = decode(command("init-v2", &next_wallet).arg("2").output()?)?;
    let replacement = next["head"].as_str().ok_or("missing rollover head")?;
    let receiver_id = "88".repeat(32);
    let rotated = decode(
        command("sign-v2", &wallet)
            .args([
                next_guard,
                &"77".repeat(32),
                "100000000",
                "22000000000",
                "1000000000",
                "50000000",
                "credit",
                &receiver_id,
                replacement,
                "--receiver-min",
                "100000000",
            ])
            .output()?,
    )?;
    assert_eq!(rotated["previous"], replacement);
    assert_eq!(rotated["slot"], 1);
    assert_eq!(rotated["mode"], "credit");
    assert_eq!(rotated["destination"], receiver_id);
    Ok(())
}

#[test]
fn wallets_reject_cross_profile_release_and_binding_other_public_fields() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let v1 = dir.path().join("v1.wallet");
    let v2 = dir.path().join("v2.wallet");
    let old = decode(command("init", &v1).arg("2").output()?)?;
    let new = decode(command("init-v2", &v2).arg("2").output()?)?;
    let old_guard = old["head"].as_str().ok_or("missing v1 head")?;
    let guard = new["head"].as_str().ok_or("missing v2 head")?;
    refuses(
        signing_command(&v1, old_guard, "20000000000", "direct").output()?,
        "wrong wallet profile",
    );
    refuses(
        command("sign", &v2)
            .args([
                guard,
                &"01".repeat(32),
                "0",
                "20000000000",
                "18950000000",
                "1000000000",
                RECIPIENT,
            ])
            .output()?,
        "wrong wallet profile",
    );
    assert_eq!(decode(command("inspect", &v1).output()?)?["bound"], false);
    assert_eq!(decode(command("inspect", &v2).output()?)?["bound"], false);
    decode(signing_command(&v2, guard, "20000000000", "direct").output()?)?;
    let id = "77".repeat(32);
    let wrong_id = "78".repeat(32);
    let other_spk = format!("0000aa20{}87", "01".repeat(32));
    let base = [
        guard,
        &id,
        "100000000",
        "20000000000",
        "1000000000",
        "50000000",
        "direct",
        RECIPIENT,
    ];
    for (i, replacement) in [
        (1, wrong_id.as_str()),
        (2, "200000000"),
        (4, "900000000"),
        (5, "50000001"),
        (6, "receipt"),
        (7, other_spk.as_str()),
    ] {
        let mut changed = base;
        changed[i] = replacement;
        refuses(
            command("sign-v2", &v2).args(changed).output()?,
            "different spend",
        );
    }
    Ok(())
}

fn assemble_payment(
    file: &Path,
    txid: &str,
    index: u32,
    value: u64,
) -> Result<(Transaction, UtxoEntry)> {
    let result = decode(
        Command::new(env!("CARGO_BIN_EXE_receive-vault"))
            .arg("--assemble")
            .arg(file)
            .args([txid, &index.to_string(), &value.to_string()])
            .output()?,
    )?;
    let tx: Transaction = serde_json::from_value(result["transaction"].clone())?;
    let spent: UtxoEntry = serde_json::from_value(result["assumed_utxo"].clone())?;
    assert_eq!(
        tx.inputs[0].previous_outpoint.transaction_id.to_string(),
        txid
    );
    assert_eq!(tx.inputs[0].previous_outpoint.index, index);
    assert_eq!(spent.amount, value);
    assert_eq!(result["fee_sompi"], 50_000_000);
    assert!(result["script_units"].as_u64().ok_or("missing meter")? > 0);
    Ok((tx, spent))
}

#[test]
fn one_wallet_witness_authorizes_the_same_payment_before_and_after_a_topup() -> Result<()> {
    for mode in ["direct", "receipt"] {
        let dir = tempfile::tempdir()?;
        let wallet = dir.path().join("vault.wallet");
        let file = dir.path().join("signed.json");
        let info = decode(command("init-v2", &wallet).arg("2").output()?)?;
        let guard = info["head"].as_str().ok_or("missing head")?;
        let signed = decode(signing_command(&wallet, guard, "20000000000", mode).output()?)?;
        fs::write(&file, serde_json::to_vec(&signed)?)?;
        let mut witnesses = vec![];
        for (source, index, value) in [
            (0x11, u32::MAX, 20_000_000_000u64),
            (0x22, 0, 22_000_000_000u64),
        ] {
            let txid = hex::encode([source; 32]);
            let (tx, _) = assemble_payment(&file, &txid, index, value)?;
            assert_eq!(tx.outputs[0].value, value - 1_050_000_000);
            assert_eq!(tx.outputs[1].value, 1_000_000_000);
            assert_eq!(tx.outputs[1].covenant.is_some(), mode == "receipt");
            witnesses.push(tx.inputs[0].signature_script.clone());
        }
        assert_eq!(witnesses[0], witnesses[1]);
    }
    Ok(())
}

#[test]
fn fresh_wallet_spends_the_rollover_output() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let old = dir.path().join("old.wallet");
    let fresh = dir.path().join("fresh.wallet");
    let last = decode(command("init-v2", &old).arg("1").output()?)?;
    let next = decode(command("init-v2", &fresh).arg("2").output()?)?;
    let guard = last["head"].as_str().ok_or("missing terminal guard")?;
    let head = next["head"].as_str().ok_or("missing rollover head")?;
    let file = dir.path().join("signed.json");

    let rollover = decode(
        signing_command(&old, guard, "20000000000", "direct")
            .arg(head)
            .output()?,
    )?;
    assert_eq!(rollover["previous"], head);
    fs::write(&file, serde_json::to_vec(&rollover)?)?;
    let (first, _) = assemble_payment(&file, &"11".repeat(32), 0, 20_000_000_000)?;
    let change = &first.outputs[0];
    let id = change
        .covenant
        .ok_or("missing rollover covenant")?
        .covenant_id;
    assert_eq!(id.to_string(), "77".repeat(32));
    assert_eq!(change.value, 18_950_000_000);
    assert_eq!(
        decode(command("inspect", &fresh).output()?)?["bound"],
        false
    );

    // The assembler reconstructs its input from the new wallet's signed fields.
    // Check it against the actual output of the old wallet's final payment.
    let payment =
        decode(signing_command(&fresh, head, &change.value.to_string(), "direct").output()?)?;
    fs::write(&file, serde_json::to_vec(&payment)?)?;
    let (second, spent) = assemble_payment(&file, &first.id().to_string(), 0, change.value)?;
    assert_eq!(spent.script_public_key, change.script_public_key);
    assert_eq!(spent.covenant_id, Some(id));
    assert_eq!(second.outputs[0].covenant.map(|c| c.covenant_id), Some(id));
    assert_eq!(second.outputs[0].value, 17_900_000_000);
    assert_eq!(decode(command("inspect", &fresh).output()?)?["bound"], true);
    Ok(())
}

#[test]
fn lost_rollover_job_can_be_reproduced_after_a_deposit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let old = dir.path().join("old.wallet");
    let fresh = dir.path().join("fresh.wallet");
    let last = decode(command("init-v2", &old).arg("1").output()?)?;
    let next = decode(command("init-v2", &fresh).arg("2").output()?)?;
    let guard = last["head"].as_str().ok_or("missing terminal guard")?;
    let head = next["head"].as_str().ok_or("missing rollover head")?;
    let sign = |balance: &str, successor: &str| {
        signing_command(&old, guard, balance, "direct")
            .arg(successor)
            .output()
    };

    // Keep only a fingerprint for comparison. No signed job is saved.
    let fingerprint = {
        let job = decode(sign("20000000000", head)?)?;
        blake3::hash(&serde_json::to_vec(&job)?)
    };
    let journal = blake3::hash(&fs::read(&old)?);
    let status = decode(command("inspect", &old).arg(guard).output()?)?;
    assert_eq!(status["bound"], true);
    assert_eq!(status["rollover_required"], true);

    // A replacement wallet chosen after the interruption changes the payment.
    let other = dir.path().join("other.wallet");
    let alternate = decode(command("init-v2", &other).arg("2").output()?)?;
    let wrong_head = alternate["head"].as_str().ok_or("missing alternate head")?;
    refuses(sign("22000000000", wrong_head)?, "different spend");

    let reopened = decode(command("inspect", &fresh).output()?)?;
    let original_head = reopened["head"].as_str().ok_or("missing original head")?;
    let retried = decode(sign("22000000000", original_head)?)?;
    let bytes = serde_json::to_vec(&retried)?;
    assert_eq!(blake3::hash(&bytes), fingerprint);
    assert_eq!(blake3::hash(&fs::read(&old)?), journal);
    assert_eq!(
        decode(command("inspect", &fresh).output()?)?["bound"],
        false
    );

    let file = dir.path().join("retried.json");
    fs::write(&file, bytes)?;
    let (tx, spent) = assemble_payment(&file, &"22".repeat(32), 3, 22_000_000_000)?;
    let id = spent.covenant_id.ok_or("missing input covenant")?;
    assert_eq!(id.to_string(), "77".repeat(32));
    assert_eq!(tx.outputs[0].covenant.map(|c| c.covenant_id), Some(id));
    assert_eq!(tx.outputs[0].value, 20_950_000_000);
    assert_eq!(tx.outputs[1].value, 1_000_000_000);
    Ok(())
}

#[test]
fn assembler_rejects_legacy_signed_jobs_even_with_the_current_profile_label() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let wallet = dir.path().join("vault.wallet");
    let file = dir.path().join("signed.json");
    let info = decode(command("init-v2", &wallet).arg("2").output()?)?;
    let guard = info["head"].as_str().ok_or("missing head")?;
    let mut signed = decode(signing_command(&wallet, guard, "20000000000", "direct").output()?)?;
    let assemble = |job: &Value| -> Result<Output> {
        fs::write(&file, serde_json::to_vec(job)?)?;
        Ok(Command::new(env!("CARGO_BIN_EXE_receive-vault"))
            .arg("--assemble")
            .arg(&file)
            .args([&"11".repeat(32), "0", "20000000000"])
            .output()?)
    };
    assert_eq!(signed["profile"], "KOC2");
    assert_eq!(signed["message_domain"], "KOC2/msg");
    signed["profile"] = "KOC1".into();
    refuses(assemble(&signed)?, "expected a KOC2 wallet signature");
    signed["profile"] = "KOC2".into();
    signed["message_domain"] = "KOC1/msg".into();
    refuses(assemble(&signed)?, "expected a KOC2 wallet signature");
    signed.as_object_mut().unwrap().remove("message_domain");
    for old_label in ["KCO2", "KOC2"] {
        signed["profile"] = old_label.into();
        refuses(assemble(&signed)?, "eea0298");
    }
    Ok(())
}

#[test]
fn signer_refuses_both_old_wallet_formats_without_touching_reservations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let wallet = dir.path().join("legacy.wallet");
    for magic in [b"KSWLT001", b"KSWLT002"] {
        // The header alone identifies the earlier hash domains. No journal
        // contents need to be interpreted before rejecting this format.
        let old = [magic.as_slice(), b"existing reservation data"].concat();
        fs::write(&wallet, &old)?;
        refuses(command("inspect", &wallet).output()?, "eea0298");
        let output = if magic == b"KSWLT001" {
            command("sign", &wallet)
                .args([
                    &"11".repeat(32),
                    &"22".repeat(32),
                    "0",
                    "200000",
                    "150000",
                    "40000",
                    RECIPIENT,
                ])
                .output()?
        } else {
            signing_command(&wallet, &"11".repeat(32), "200000", "direct").output()?
        };
        refuses(output, "eea0298");
        assert_eq!(fs::read(&wallet)?, old);
    }
    Ok(())
}

#[test]
fn address_by_covenant_id_credits_an_existing_key_without_using_its_wallet() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let sender = dir.path().join("sender.wallet");
    let receiver = dir.path().join("receiver.wallet");
    let file = dir.path().join("credit.json");
    let sender_init = decode(command("init-v2", &sender).arg("2").output()?)?;
    let receiver_init = decode(command("init-v2", &receiver).arg("2").output()?)?;
    let guard = sender_init["head"].as_str().ok_or("missing sender head")?;
    let receiving_guard = receiver_init["head"]
        .as_str()
        .ok_or("missing receiver head")?;
    let sender_id = "77".repeat(32);
    let receiver_id = "aa".repeat(32);
    let payment = |destination: &str| {
        let mut c = command("sign-v2", &sender);
        c.args([
            guard,
            &sender_id,
            "100000000",
            "20000000000",
            "1000000000",
            "50000000",
            "credit",
            destination,
        ]);
        c
    };
    for invalid in [&sender_id, &"00".repeat(32), &"22".repeat(31)] {
        refuses(
            payment(invalid)
                .args(["--receiver-min", "1000000000"])
                .output()?,
            "distinct nonzero receiver covenant ID",
        );
    }
    let initial_journal = fs::read(&sender)?;
    refuses(
        payment(&receiver_id).output()?,
        "fresh credit requires --receiver-min",
    );
    for invalid_minimum in ["1000000001", "0"] {
        refuses(
            payment(&receiver_id)
                .args(["--receiver-min", invalid_minimum])
                .output()?,
            "receiver's positive minimum",
        );
    }
    assert_eq!(fs::read(&sender)?, initial_journal);
    assert_eq!(
        decode(command("inspect", &sender).output()?)?["bound"],
        false
    );
    // The sender's minimum is 1 KAS. The receiver accepts this exact 10 KAS payment.
    let signed = decode(
        payment(&receiver_id)
            .args(["--receiver-min", "1000000000"])
            .output()?,
    )?;
    assert_eq!(decode(payment(&receiver_id).output()?)?, signed);
    refuses(payment(&"ab".repeat(32)).output()?, "different spend");
    fs::write(&file, serde_json::to_vec(&signed)?)?;
    let assembled = decode(
        Command::new(env!("CARGO_BIN_EXE_receive-vault"))
            .arg("--assemble")
            .arg(&file)
            .args([
                &"11".repeat(32),
                "2",
                "20000000000",
                &"22".repeat(32),
                "3",
                "30000000000",
                receiving_guard,
                "1000000000",
            ])
            .output()?,
    )?;
    let tx: Transaction = serde_json::from_value(assembled["transaction"].clone())?;
    assert_eq!(tx.inputs.len(), 2);
    assert_eq!(tx.outputs.len(), 2);
    assert_eq!(tx.outputs[0].value, 18_950_000_000);
    assert_eq!(tx.outputs[1].value, 31_000_000_000);
    assert_eq!(
        tx.outputs[0]
            .covenant
            .ok_or("missing sender continuation")?
            .covenant_id
            .to_string(),
        sender_id
    );
    assert_eq!(
        tx.outputs[1]
            .covenant
            .ok_or("missing recipient continuation")?
            .covenant_id
            .to_string(),
        receiver_id
    );
    assert_eq!(
        decode(command("inspect", &receiver).output()?)?["bound"],
        false
    );
    Ok(())
}
