//! Local, finite-chain research signer. The wallet file is the only mutable authority.
use std::{
    env,
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    process::ExitCode,
};

use kaspa_chain_ots::{
    Spend,
    ots::{SigningKey, Word, link},
};
use serde_json::json;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const MAGIC: &[u8; 8] = b"KSWLT001";
const HEADER_BYTES: u64 = 8 + 4 + 32 + 32;
const RECORD_BYTES: usize = 1 + 32 + 32;
const MAX_SLOTS: u32 = 4096;
const ZERO: Word = [0; 32];
const USAGE: &str = "chain-wallet init FILE SLOTS\nchain-wallet inspect FILE [CURRENT_GUARD]\nchain-wallet sign FILE CURRENT_GUARD TXID INDEX INPUT_SOMPI CHANGE_SOMPI PAYMENT_SOMPI SPK_HEX [ROLLOVER_HEAD]";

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

fn key(master: &Word, slot: u32) -> SigningKey {
    SigningKey::from_seed(keyed(
        master,
        b"kaspa-chain-wallet/v1/slot",
        &[&slot.to_le_bytes()],
    ))
}

fn record(master: &Word, slot: u32, binding: Option<Word>) -> [u8; RECORD_BYTES] {
    let mut out = [0; RECORD_BYTES];
    out[0] = u8::from(binding.is_some());
    out[1..33].copy_from_slice(&binding.unwrap_or(ZERO));
    let tag = keyed(
        master,
        b"kaspa-chain-wallet/v1/record",
        &[&slot.to_le_bytes(), &out[..33]],
    );
    out[33..].copy_from_slice(&tag);
    out
}

fn table_tag(master: &Word, count: u32, table: &[u8]) -> Word {
    keyed(
        master,
        b"kaspa-chain-wallet/v1/table",
        &[MAGIC, &count.to_le_bytes(), table],
    )
}

fn slots(count: u32) -> Result<u32> {
    if (1..=MAX_SLOTS).contains(&count) {
        Ok(count)
    } else {
        Err(format!("slot count must be between 1 and {MAX_SLOTS}").into())
    }
}

fn init(path: &Path, count: u32) -> Result<serde_json::Value> {
    let count = slots(count)?;
    let mut master = ZERO;
    getrandom::getrandom(&mut master)
        .map_err(|e| format!("operating system random source: {e}"))?;
    let mut table = Vec::with_capacity(count as usize * 32);
    let mut guard = ZERO;
    for slot in 1..=count {
        guard = link(guard, key(&master, slot).public_key());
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
    file.write_all(MAGIC)?;
    file.write_all(&count.to_le_bytes())?;
    file.write_all(&master)?;
    file.write_all(&table_tag(&master, count, &table))?;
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
    Ok(json!({"head": hex::encode(guard), "slots": count}))
}

struct Wallet {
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
        if &magic != MAGIC {
            return Err("unrecognized wallet file".into());
        }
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
        if tag != table_tag(&master, count, &table) {
            return Err("damaged wallet guard table".into());
        }
        let guards = table
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect();
        Ok(Self {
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
        let desired = keyed(&self.master, b"kaspa-chain-wallet/v1/bind", &[transcript]);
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
        Ok(
            json!({"head": hex::encode(head), "slots": self.guards.len(), "guard": hex::encode(guard),
            "slot": slot, "bound": bound, "rollover_required": slot == 1}),
        )
    }

    fn sign(&mut self, args: &[String]) -> Result<serde_json::Value> {
        let guard = word(&args[0])?;
        let slot = self.slot(guard)?;
        let predecessor = self.predecessor(slot);
        let previous = match (slot, args.get(7)) {
            (1, Some(value)) => {
                let target = word(value)?;
                if target == ZERO || self.guards.contains(&target) {
                    return Err("rollover needs a nonzero head of a distinct fresh wallet".into());
                }
                target
            }
            (1, None) => return Err("last slot requires a fresh wallet's rollover head".into()),
            (_, Some(_)) => return Err("rollover is available only on the last slot".into()),
            (_, None) => predecessor,
        };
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
        let signing_key = key(&self.master, slot);
        if link(predecessor, signing_key.public_key()) != guard {
            return Err("signing implementation does not match this wallet's guard".into());
        }
        self.reserve(slot, &transcript)?;
        let sig = signing_key.sign(&transcript);
        Ok(
            json!({"guard": hex::encode(guard), "slot": slot, "previous": hex::encode(previous),
            "salt": hex::encode(sig.salt), "proof": hex::encode(sig.proof),
            "spend": { "txid": hex::encode(spend.txid), "index": spend.index,
                "input_value": spend.input_value, "change": spend.change, "payment": spend.payment,
                "payment_spk": hex::encode(spend.payment_spk) }}),
        )
    }
}

fn run() -> Result<serde_json::Value> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, path, count] if cmd == "init" => init(Path::new(path), count.parse()?),
        [cmd, path, guard @ ..] if cmd == "inspect" && guard.len() <= 1 => {
            Wallet::open(Path::new(path))?.inspect(guard.first().map(|s| word(s)).transpose()?)
        }
        [cmd, path, fields @ ..] if cmd == "sign" && (7..=8).contains(&fields.len()) => {
            Wallet::open(Path::new(path))?.sign(fields)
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
