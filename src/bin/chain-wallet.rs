//! Local, finite-chain research signer. The wallet file is the only mutable authority.
use std::{
    env,
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    process::ExitCode,
};

use kaspa_consensus_core::constants::MAX_SOMPI;
use kaspa_ots_chain::{
    Spend,
    advanced::{Mode, Pay},
    ots::{KOC1_MESSAGE_DOMAIN, KOC2_MESSAGE_DOMAIN, Signature, SigningKey, Word, link},
};
use serde_json::json;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Profile {
    OneTime,
    Receive,
}

impl Profile {
    fn magic(self) -> &'static [u8; 8] {
        match self {
            Self::OneTime => b"KOCWLT01",
            Self::Receive => b"KOCWLT02",
        }
    }
    fn slot_domain(self) -> &'static [u8] {
        match self {
            Self::OneTime => b"KOC1/wallet/slot",
            Self::Receive => b"KOC2/wallet/slot",
        }
    }
}
const HEADER_BYTES: u64 = 8 + 4 + 32 + 32;
const RECORD_BYTES: usize = 1 + 32 + 32;
const MAX_SLOTS: u32 = 4096;
const ZERO: Word = [0; 32];
const USAGE: &str = "\
chain-wallet init FILE SLOTS
chain-wallet init-v2 FILE SLOTS
chain-wallet inspect FILE [CURRENT_GUARD]
chain-wallet sign FILE CURRENT_GUARD TXID INDEX INPUT_SOMPI CHANGE_SOMPI PAYMENT_SOMPI SPK_HEX [ROLLOVER_HEAD]
chain-wallet sign-v2 FILE CURRENT_GUARD COVENANT_ID MIN_RECEIVE LIVE_BALANCE PAYMENT ALLOWANCE direct|receipt TARGET_SPK [ROLLOVER_HEAD]
chain-wallet sign-v2 FILE CURRENT_GUARD COVENANT_ID MIN_RECEIVE LIVE_BALANCE PAYMENT ALLOWANCE credit RECEIVER_ID [ROLLOVER_HEAD] --receiver-min SOMPI";

fn word(s: &str) -> Result<Word> {
    let mut bytes = ZERO;
    hex::decode_to_slice(s, &mut bytes).map_err(|_| "expected exactly 32 bytes of hexadecimal")?;
    Ok(bytes)
}

fn keyed(master: &Word, domain: &[u8], parts: &[&[u8]]) -> Word {
    let mut h = blake3::Hasher::new_keyed(master);
    h.update(domain);
    for part in parts {
        h.update(part);
    }
    *h.finalize().as_bytes()
}

fn key(profile: Profile, master: &Word, slot: u32) -> SigningKey {
    SigningKey::from_seed(keyed(master, profile.slot_domain(), &[&slot.to_le_bytes()]))
}

fn record(master: &Word, slot: u32, binding: Option<Word>) -> [u8; RECORD_BYTES] {
    let mut out = [0; RECORD_BYTES];
    out[0] = u8::from(binding.is_some());
    out[1..33].copy_from_slice(&binding.unwrap_or(ZERO));
    let tag = keyed(
        master,
        b"KOC/wallet/record",
        &[&slot.to_le_bytes(), &out[..33]],
    );
    out[33..].copy_from_slice(&tag);
    out
}

fn table_tag(profile: Profile, master: &Word, count: u32, table: &[u8]) -> Word {
    keyed(
        master,
        b"KOC/wallet/table",
        &[profile.magic(), &count.to_le_bytes(), table],
    )
}

fn slots(count: u32) -> Result<u32> {
    if (1..=MAX_SLOTS).contains(&count) {
        Ok(count)
    } else {
        Err(format!("slot count must be between 1 and {MAX_SLOTS}").into())
    }
}

fn init(profile: Profile, path: &Path, count: u32) -> Result<serde_json::Value> {
    let count = slots(count)?;
    let mut master = ZERO;
    getrandom::getrandom(&mut master)
        .map_err(|e| format!("operating system random source: {e}"))?;
    let mut table = Vec::with_capacity(count as usize * 32);
    let mut guard = ZERO;
    for slot in 1..=count {
        guard = link(guard, key(profile, &master, slot).public_key());
        table.extend_from_slice(&guard);
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.lock()?;
    file.write_all(profile.magic())?;
    file.write_all(&count.to_le_bytes())?;
    file.write_all(&master)?;
    file.write_all(&table_tag(profile, &master, count, &table))?;
    file.write_all(&table)?;
    for slot in 1..=count {
        file.write_all(&record(&master, slot, None))?;
    }
    file.sync_all()?;
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        File::open(parent)?.sync_all()?;
    }
    let mut info = json!({"head": hex::encode(guard), "slots": count});
    if profile == Profile::Receive {
        info["profile"] = "KOC2".into();
    }
    Ok(info)
}

struct Wallet {
    profile: Profile,
    file: File,
    master: Word,
    guards: Vec<Word>,
}

impl Wallet {
    // Holding the handle holds the OS lock through every read, reservation, and signature.
    fn open(path: &Path) -> Result<Self> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        file.lock()?;
        let mut magic = [0; 8];
        file.read_exact(&mut magic)?;
        let profile = match &magic {
            b"KOCWLT01" => Profile::OneTime,
            b"KOCWLT02" => Profile::Receive,
            b"KSWLT001" | b"KSWLT002" => {
                return Err(
                    "legacy wallet. Use revision eea0298 with the original journal for this vault"
                        .into(),
                );
            }
            _ => return Err("unrecognized wallet file".into()),
        };
        let mut count_bytes = [0; 4];
        file.read_exact(&mut count_bytes)?;
        let count = slots(u32::from_le_bytes(count_bytes))?;
        let expected_size = HEADER_BYTES + u64::from(count) * (32 + RECORD_BYTES as u64);
        if file.metadata()?.len() != expected_size {
            return Err("incomplete or damaged wallet".into());
        }
        let mut master = ZERO;
        let mut tag = ZERO;
        let mut table = vec![0; count as usize * 32];
        file.read_exact(&mut master)?;
        file.read_exact(&mut tag)?;
        file.read_exact(&mut table)?;
        if tag != table_tag(profile, &master, count, &table) {
            return Err("damaged wallet guard table".into());
        }
        let guards = table
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect();
        Ok(Self {
            profile,
            file,
            master,
            guards,
        })
    }

    fn slot(&self, guard: Word) -> Result<u32> {
        self.guards
            .iter()
            .position(|g| *g == guard)
            .map(|i| i as u32 + 1)
            .ok_or_else(|| "unknown current guard".into())
    }

    fn require_profile(&self, expected: Profile) -> Result<()> {
        if self.profile != expected {
            return Err("wrong wallet profile for this command".into());
        }
        Ok(())
    }

    fn predecessor(&self, slot: u32) -> Word {
        if slot == 1 {
            ZERO
        } else {
            self.guards[slot as usize - 2]
        }
    }

    fn offset(&self, slot: u32) -> u64 {
        HEADER_BYTES + 32 * self.guards.len() as u64 + u64::from(slot - 1) * RECORD_BYTES as u64
    }

    fn binding(&mut self, slot: u32) -> Result<Option<Word>> {
        self.file.seek(SeekFrom::Start(self.offset(slot)))?;
        let mut stored = [0; RECORD_BYTES];
        self.file.read_exact(&mut stored)?;
        let value = match stored[0] {
            0 => None,
            1 => Some(stored[1..33].try_into()?),
            _ => return Err("damaged reservation; this slot cannot sign".into()),
        };
        if stored != record(&self.master, slot, value) {
            return Err("damaged reservation; this slot cannot sign".into());
        }
        Ok(value)
    }

    fn reserve(&mut self, slot: u32, transcript: &[u8]) -> Result<()> {
        let desired = keyed(&self.master, b"KOC/wallet/bind", &[transcript]);
        match self.binding(slot)? {
            Some(bound) if bound != desired => {
                return Err("slot already bound to a different spend".into());
            }
            Some(_) => {}
            None => {
                self.file.seek(SeekFrom::Start(self.offset(slot)))?;
                self.file
                    .write_all(&record(&self.master, slot, Some(desired)))?;
            }
        }
        // A previous process may have died after writing but before flushing. A retry
        // must make even an already-matching record durable before exposing secrets.
        self.file.sync_all()?;
        Ok(())
    }

    fn inspect(&mut self, requested: Option<Word>) -> Result<serde_json::Value> {
        let head = *self.guards.last().unwrap();
        let guard = requested.unwrap_or(head);
        let slot = self.slot(guard)?;
        let bound = self.binding(slot)?.is_some();
        let mut info = json!({"head": hex::encode(head), "slots": self.guards.len(), "guard": hex::encode(guard),
            "slot": slot, "bound": bound, "rollover_required": slot == 1});
        if self.profile == Profile::Receive {
            info["profile"] = "KOC2".into();
        }
        Ok(info)
    }

    fn next_guard(&self, slot: u32, rollover: Option<&String>) -> Result<Word> {
        Ok(match (slot, rollover) {
            (1, Some(value)) => {
                let target = word(value)?;
                if target == ZERO || self.guards.contains(&target) {
                    return Err("rollover needs a nonzero head of a distinct fresh wallet".into());
                }
                target
            }
            (1, None) => return Err("last slot requires a fresh wallet's rollover head".into()),
            (_, Some(_)) => return Err("rollover is available only on the last slot".into()),
            (_, None) => self.predecessor(slot),
        })
    }

    fn reserve_and_sign(&mut self, guard: Word, slot: u32, transcript: &[u8]) -> Result<Signature> {
        let signing_key = key(self.profile, &self.master, slot);
        if link(self.predecessor(slot), signing_key.public_key()) != guard {
            return Err("signing implementation does not match this wallet's guard".into());
        }
        self.reserve(slot, transcript)?;
        Ok(match self.profile {
            Profile::OneTime => signing_key.sign(transcript),
            Profile::Receive => signing_key.sign_v2(transcript),
        })
    }

    fn sign(&mut self, args: &[String]) -> Result<serde_json::Value> {
        self.require_profile(Profile::OneTime)?;
        let guard = word(&args[0])?;
        let slot = self.slot(guard)?;
        let previous = self.next_guard(slot, args.get(7))?;
        let spend = Spend {
            txid: word(&args[1])?,
            index: args[2].parse()?,
            input_value: args[3].parse()?,
            change: args[4].parse()?,
            payment: args[5].parse()?,
            payment_spk: hex::decode(&args[6])?,
            previous,
        };
        let transcript = spend.transcript()?;
        let sig = self.reserve_and_sign(guard, slot, &transcript)?;
        Ok(json!({"message_domain": KOC1_MESSAGE_DOMAIN,
            "guard": hex::encode(guard), "slot": slot, "previous": hex::encode(previous),
            "salt": hex::encode(sig.salt), "proof": hex::encode(sig.proof),
            "spend": { "txid": hex::encode(spend.txid), "index": spend.index,
                "input_value": spend.input_value, "change": spend.change, "payment": spend.payment,
                "payment_spk": hex::encode(spend.payment_spk) }}))
    }

    fn sign_receive_payment(
        &mut self,
        args: &[String],
        receiver_min: Option<u64>,
    ) -> Result<serde_json::Value> {
        self.require_profile(Profile::Receive)?;
        let guard = word(&args[0])?;
        let slot = self.slot(guard)?;
        let previous = self.next_guard(slot, args.get(8))?;
        let live_balance: u64 = args[3].parse()?;
        let pay = Pay {
            covenant_id: word(&args[1])?,
            guard,
            previous,
            min_receive: args[2].parse()?,
            payment: args[4].parse()?,
            allowance: args[5].parse()?,
            mode: match args[6].as_str() {
                "direct" => Mode::Direct,
                "receipt" => Mode::Receipt,
                "credit" => Mode::Credit,
                _ => return Err("payment mode must be direct, receipt or credit".into()),
            },
            destination: hex::decode(&args[7])?,
        };
        let transcript = pay.transcript()?;
        match (pay.mode, receiver_min) {
            (Mode::Credit, Some(minimum)) if minimum == 0 || pay.payment < minimum => {
                return Err("credit must meet the receiver's positive minimum in sompi".into());
            }
            // A matching reservation can reproduce the exact witness from an older CLI.
            // reserve() checks its transcript under this same exclusive wallet lock.
            (Mode::Credit, None) if self.binding(slot)?.is_none() => {
                return Err(
                    "fresh credit requires --receiver-min SOMPI from the verified recipient vault"
                        .into(),
                );
            }
            (Mode::Direct | Mode::Receipt, Some(_)) => {
                return Err("--receiver-min applies only to credit".into());
            }
            _ => {}
        }
        // A borrow can replace the outpoint and increase the balance. The
        // journal binds only the stable authorization the contract verifies.
        if live_balance > MAX_SOMPI
            || pay
                .payment
                .checked_add(pay.allowance)
                .is_none_or(|debit| debit >= live_balance)
        {
            return Err(
                "observed balance must fund the debit and leave positive vault change".into(),
            );
        }
        let sig = self.reserve_and_sign(guard, slot, &transcript)?;
        Ok(json!({
            "profile": "KOC2", "message_domain": KOC2_MESSAGE_DOMAIN, "slot": slot,
            "covenant_id": hex::encode(pay.covenant_id), "guard": hex::encode(guard),
            "previous": hex::encode(previous), "min_receive": pay.min_receive,
            "payment": pay.payment, "allowance": pay.allowance, "mode": args[6],
            "destination": hex::encode(pay.destination),
            "salt": hex::encode(sig.salt), "proof": hex::encode(sig.proof),
        }))
    }
}

fn run() -> Result<serde_json::Value> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, path, count] if cmd == "init" => {
            init(Profile::OneTime, Path::new(path), count.parse()?)
        }
        [cmd, path, count] if cmd == "init-v2" => {
            init(Profile::Receive, Path::new(path), count.parse()?)
        }
        [cmd, path, guard @ ..] if cmd == "inspect" && guard.len() <= 1 => {
            Wallet::open(Path::new(path))?.inspect(guard.first().map(|s| word(s)).transpose()?)
        }
        [cmd, path, fields @ ..] if cmd == "sign" && (7..=8).contains(&fields.len()) => {
            Wallet::open(Path::new(path))?.sign(fields)
        }
        [cmd, path, fields @ ..] if cmd == "sign-v2" => {
            let (fields, receiver_min) = match fields {
                [fields @ .., flag, amount] if flag == "--receiver-min" => {
                    (fields, Some(amount.parse()?))
                }
                fields => (fields, None),
            };
            if !(8..=9).contains(&fields.len()) {
                return Err(USAGE.into());
            }
            Wallet::open(Path::new(path))?.sign_receive_payment(fields, receiver_min)
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(value) => {
            println!("{value}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaspa_ots_chain::ots::verify_v2;

    #[test]
    fn koc2_resumes_after_reservation_before_signing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sender.wallet");
        let info = init(Profile::Receive, &path, 2)?;
        let guard = word(info["head"].as_str().ok_or("missing head")?)?;
        let mut wallet = Wallet::open(&path)?;
        let slot = wallet.slot(guard)?;
        let pk = key(wallet.profile, &wallet.master, slot).public_key();
        let mut payment = Pay {
            covenant_id: [0x77; 32],
            guard,
            previous: wallet.predecessor(slot),
            min_receive: 100_000_000,
            payment: 1_000_000_000,
            allowance: 50_000_000,
            mode: Mode::Credit,
            destination: vec![0xaa; 32],
        };
        let original = payment.transcript()?;

        // Stop at the durable boundary without generating a witness.
        wallet.reserve(slot, &original)?;
        drop(wallet);

        let mut reopened = Wallet::open(&path)?;
        let reservation = reopened.binding(slot)?.ok_or("lost reservation")?;
        payment.payment += 1;
        let error = reopened
            .reserve_and_sign(guard, slot, &payment.transcript()?)
            .err()
            .ok_or("changed payment unexpectedly signed")?;
        assert!(error.to_string().contains("different spend"));
        let signature = reopened.reserve_and_sign(guard, slot, &original)?;
        assert!(verify_v2(pk, &original, &signature));
        drop(reopened);

        // A second restart must keep the original binding and reproduce its witness.
        let mut retry = Wallet::open(&path)?;
        assert_eq!(retry.binding(slot)?, Some(reservation));
        assert_eq!(retry.reserve_and_sign(guard, slot, &original)?, signature);
        assert_eq!(retry.binding(slot)?, Some(reservation));
        Ok(())
    }
}
