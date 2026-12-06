//! Deterministic, classic Lamport comparison fixture for bench/lamport.ag.
//! Each 64-byte pair carries the selected secret and the opposite public hash.

use super::*;

fn secret(seed: &Word, position: u16, side: u8) -> Word {
    let mut hash = blake3::Hasher::new_keyed(seed);
    hash.update(b"KLP1/start");
    hash.update(&position.to_le_bytes());
    hash.update(&[side]);
    *hash.finalize().as_bytes()
}

fn public_key(seed: &Word) -> Word {
    let mut hash = blake3::Hasher::new();
    hash.update(b"KLP1/pk");
    for position in 0..256 {
        for side in 0..=1 {
            hash.update(blake3::hash(&secret(seed, position, side)).as_bytes());
        }
    }
    *hash.finalize().as_bytes()
}

fn proof(seed: &Word, message: &[u8]) -> Vec<u8> {
    let mut challenge = blake3::Hasher::new();
    challenge.update(b"KLP1/msg");
    challenge.update(message);
    let digest = challenge.finalize();
    let mut words = Vec::with_capacity(16_384);
    for (i, octet) in digest.as_bytes().iter().enumerate() {
        for bit in 0..8 {
            let selected = (octet >> bit) & 1;
            for side in 0..=1 {
                let node = secret(seed, (8 * i + bit) as u16, side);
                if side == selected {
                    words.extend_from_slice(&node);
                } else {
                    words.extend_from_slice(blake3::hash(&node).as_bytes());
                }
            }
        }
    }
    words
}

pub(super) fn run(artifact: &Artifact) -> Result<()> {
    let builder = TxBuilder::new(artifact)?;
    let seed = [0x11; 32];
    let previous = link(VAULT_SALT, [0; 32], public_key(&[0x22; 32]));
    let head = link(VAULT_SALT, previous, public_key(&seed));
    let coin = initial_coin(&builder, head)?;
    let to = destination();
    let spend = fixture_spend(&coin, previous, &to)?;
    let words = proof(&seed, &spend.transcript()?);
    let call = EntryCall::new("pay").args(args![previous, words]);
    let payment = build_call(&builder, coin, &spend, to, call)?;
    report("Lamport step 1", &payment)
}

#[cfg(test)]
#[test]
fn compressed_lamport_spends_under_declared_vm_budget() -> Result<()> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("bench/lamport.ag");
    run(&build_contract(&path)?)
}
