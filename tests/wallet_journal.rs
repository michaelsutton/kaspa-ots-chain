use serde_json::Value;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!(
            "kaspa-chain-wallet-test-{}-{stamp}-{id}",
            std::process::id()
        )))
    }

    fn cmd(&self, operation: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_chain-wallet"));
        command.arg(operation).arg(&self.0);
        command
    }

    fn init(&self, slots: u32) -> String {
        json(self.cmd("init").arg(slots.to_string()).output().unwrap())["head"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn sign(&self, guard: &str, payment: &str) -> Command {
        let mut command = self.cmd("sign");
        command.args([
            guard,
            &"01".repeat(32),
            "4294967295",
            "100000",
            "50000",
            payment,
            "000051",
        ]);
        command
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn json(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn racing_processes_bind_one_transcript_and_replay_only_that_witness() {
    let wallet = Fixture::new();
    let head = wallet.init(2);
    let left = wallet
        .sign(&head, "10000")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let right = wallet
        .sign(&head, "20000")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let left = left.wait_with_output().unwrap();
    let right = right.wait_with_output().unwrap();
    assert_ne!(left.status.success(), right.status.success());
    let (payment, allowed, rejected) = if left.status.success() {
        ("10000", left, right)
    } else {
        ("20000", right, left)
    };
    assert!(rejected.stdout.is_empty());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("different spend"));
    let witness = json(allowed);
    assert_eq!(json(wallet.sign(&head, payment).output().unwrap()), witness);
    assert_eq!(
        json(wallet.cmd("inspect").arg(&head).output().unwrap())["bound"],
        true
    );
    assert_eq!(
        witness["proof"].as_str().unwrap().len(),
        kaspa_ots_chain::ots::PROOF_BYTES * 2
    );

    let last = witness["previous"].as_str().unwrap();
    let vault_salt = witness["vault_salt"].as_str().unwrap();
    assert!(
        !wallet
            .sign(last, "10000")
            .output()
            .unwrap()
            .status
            .success()
    );
    let next = Fixture::new();
    let fresh = json(next.cmd("init").args(["2", vault_salt]).output().unwrap());
    let replacement = fresh["head"].as_str().unwrap();
    // This wallet's own head, then a fresh head without this wallet's vault salt.
    for refused in [&*format!("{vault_salt}{head}"), replacement] {
        assert!(
            !wallet
                .sign(last, "10000")
                .arg(refused)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    let rotated = json(
        wallet
            .sign(last, "10000")
            .arg(format!("{vault_salt}{replacement}"))
            .output()
            .unwrap(),
    );
    assert_eq!(rotated["previous"], replacement);
    assert_eq!(rotated["slot"], 1);
    assert!(
        !wallet
            .cmd("init")
            .arg("2")
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn damaged_slot_never_releases_a_witness() {
    let wallet = Fixture::new();
    let head = wallet.init(2);
    // Change one authenticated byte of the head slot, as a partial write could.
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&wallet.0)
        .unwrap();
    f.seek(SeekFrom::End(-1)).unwrap();
    let mut b = [0];
    f.read_exact(&mut b).unwrap();
    f.seek(SeekFrom::End(-1)).unwrap();
    f.write_all(&[b[0] ^ 1]).unwrap();
    f.sync_all().unwrap();
    drop(f);
    let output = wallet.sign(&head, "10000").output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("damaged reservation"));
}
