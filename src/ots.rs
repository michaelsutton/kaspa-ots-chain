//! Fixed-sum, base-16 one-time signatures for the KOC1 and KOC2 covenants.
//! The security assumptions and exact encodings are in `docs/cryptography.md`.

pub type Word = [u8; 32];
/// Public per-vault bytes in every link, so one preimage guess fits one vault only.
pub type VaultSalt = [u8; 16];

pub const CHAINS: usize = 64;
pub const TARGET_SUM: u16 = 480;
pub const PROOF_BYTES: usize = CHAINS * 32;
pub const KOC1_MESSAGE_DOMAIN: &str = "KOC1/msg";
pub const KOC2_MESSAGE_DOMAIN: &str = "KOC2/msg";
const CHAIN_END: u8 = 15;

/// A single-use signing handle. Reconstructing it from a reused seed bypasses
/// the type-level protection. A wallet must durably retire the key before release.
pub struct SigningKey {
    seed: Word,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub sig_salt: Word,
    pub proof: Vec<u8>,
}

fn keyed_hash(key: &Word, pieces: &[&[u8]]) -> Word {
    let mut hasher = blake3::Hasher::new_keyed(key);
    for piece in pieces {
        hasher.update(piece);
    }
    *hasher.finalize().as_bytes()
}

fn chain(mut state: Word, steps: u8) -> Word {
    for _ in 0..steps {
        state = *blake3::hash(&state).as_bytes();
    }
    state
}

fn challenge(domain: &[u8], sig_salt: &Word, transcript: &[u8]) -> [u8; CHAINS] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(sig_salt);
    hasher.update(transcript);
    let digest = hasher.finalize();
    let mut digits = [0; CHAINS];
    for (&byte, pair) in digest.as_bytes().iter().zip(digits.chunks_exact_mut(2)) {
        pair[0] = byte >> 4;
        pair[1] = byte & 15;
    }
    digits
}

fn valid_sum(digits: &[u8; CHAINS]) -> bool {
    digits.iter().copied().map(u16::from).sum::<u16>() == TARGET_SUM
}

fn endpoint_hasher() -> blake3::Hasher {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"KOC1/pk");
    hasher
}

impl SigningKey {
    /// Import 32 secret, uniformly random bytes dedicated to this key.
    pub fn from_seed(seed: Word) -> Self {
        Self { seed }
    }

    fn start(&self, index: u8) -> Word {
        keyed_hash(&self.seed, &[b"KOC1/start", &[index]])
    }

    pub fn public_key(&self) -> Word {
        let mut pk = endpoint_hasher();
        for index in 0..CHAINS as u8 {
            pk.update(&chain(self.start(index), CHAIN_END));
        }
        *pk.finalize().as_bytes()
    }

    /// Consume this key and sign one canonical transaction transcript.
    pub fn sign(self, transcript: &[u8]) -> Signature {
        self.sign_in_domain(KOC1_MESSAGE_DOMAIN.as_bytes(), transcript)
    }

    /// Sign a KOC2 vault intent. Dedicate the seed to exactly one profile.
    pub fn sign_v2(self, transcript: &[u8]) -> Signature {
        self.sign_in_domain(KOC2_MESSAGE_DOMAIN.as_bytes(), transcript)
    }

    fn sign_in_domain(self, domain: &[u8], transcript: &[u8]) -> Signature {
        let nonce_key = keyed_hash(&self.seed, &[b"KOC1/nonce", transcript]);
        for attempt in 0..=u64::MAX {
            let sig_salt = keyed_hash(&nonce_key, &[b"KOC1/trial", &attempt.to_le_bytes()]);
            let digits = challenge(domain, &sig_salt, transcript);
            if valid_sum(&digits) {
                let mut proof = Vec::with_capacity(PROOF_BYTES);
                for (index, digit) in digits.into_iter().enumerate() {
                    proof.extend_from_slice(&chain(self.start(index as u8), digit));
                }
                return Signature { sig_salt, proof };
            }
        }
        panic!("exhausted all 2^64 fixed-sum signature nonce trials");
    }
}

/// Authenticate this one-time public key and its predecessor guard together.
pub fn link(vault_salt: VaultSalt, previous: Word, pk: Word) -> Word {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"KOC1/link");
    hasher.update(&vault_salt);
    hasher.update(&previous);
    hasher.update(&pk);
    *hasher.finalize().as_bytes()
}

pub fn verify(pk: Word, transcript: &[u8], sig: &Signature) -> bool {
    verify_in_domain(KOC1_MESSAGE_DOMAIN.as_bytes(), pk, transcript, sig)
}

pub fn verify_v2(pk: Word, transcript: &[u8], sig: &Signature) -> bool {
    verify_in_domain(KOC2_MESSAGE_DOMAIN.as_bytes(), pk, transcript, sig)
}

fn verify_in_domain(domain: &[u8], pk: Word, transcript: &[u8], sig: &Signature) -> bool {
    if sig.proof.len() != PROOF_BYTES {
        return false;
    }
    let digits = challenge(domain, &sig.sig_salt, transcript);
    if !valid_sum(&digits) {
        return false;
    }
    let mut recovered = endpoint_hasher();
    for (part, digit) in sig.proof.chunks_exact(32).zip(digits) {
        let state: Word = part.try_into().expect("chunks_exact yields 32 bytes");
        recovered.update(&chain(state, CHAIN_END - digit));
    }
    pk == *recovered.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_test_vector() -> (Word, &'static [u8], Signature) {
        let seed = std::array::from_fn(|i| i as u8);
        let key = SigningKey::from_seed(seed);
        let transcript = b"Kaspa KOC1 vector 1";
        (key.public_key(), transcript, key.sign(transcript))
    }

    fn assert_matches_vector(
        profile: &str,
        pk: Word,
        previous: Word,
        transcript: &[u8],
        sig: &Signature,
    ) {
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../tests/vectors/signatures.json")).unwrap();
        let expected = vectors.iter().find(|v| v["profile"] == profile).unwrap();
        let seed = hex::decode(expected["seed"].as_str().unwrap()).unwrap();
        let seed: Word = seed.try_into().unwrap();
        assert_eq!(SigningKey::from_seed(seed).public_key(), pk);
        assert_eq!(expected["public_key"], hex::encode(pk));
        assert_eq!(expected["predecessor"], hex::encode(previous));
        let guard = link([0x4c; 16], previous, pk);
        assert_eq!(expected["guard"], hex::encode(guard));
        assert_eq!(expected["transcript"], hex::encode(transcript));
        assert_eq!(expected["sig_salt"], hex::encode(sig.sig_salt));
        assert_eq!(
            expected["blake3_proof"],
            blake3::hash(&sig.proof).to_string()
        );
        assert_eq!(sig.proof.len(), PROOF_BYTES);
        let bytes = [sig.sig_salt.as_slice(), &sig.proof].concat();
        assert_eq!(expected["signature"], hex::encode(bytes));
        let message_digest = blake3::Hasher::new()
            .update(profile.as_bytes())
            .update(b"/msg")
            .update(&sig.sig_salt)
            .update(transcript)
            .finalize();
        assert_eq!(expected["message_digest"], message_digest.to_string());
    }

    #[test]
    fn matches_independent_portable_blake3_vector() {
        let (pk, transcript, sig) = from_test_vector();
        assert_matches_vector("KOC1", pk, [0xa5; 32], transcript, &sig);
        assert!(verify(pk, transcript, &sig));
        assert!(!verify_v2(pk, transcript, &sig));
    }

    #[test]
    fn receive_vault_credit_matches_independent_portable_blake3_vector() {
        use crate::advanced::{Mode, Pay};
        let key = SigningKey::from_seed(std::array::from_fn(|i| 0x20 + i as u8));
        let pk = key.public_key();
        let previous = [0xa5; 32];
        let pay = Pay {
            covenant_id: [0x11; 32],
            guard: link([0x4c; 16], previous, pk),
            previous,
            min_receive: 100_000_000,
            payment: 300_000_000,
            allowance: 50_000,
            mode: Mode::Credit,
            destination: vec![0x22; 32],
        };
        let transcript = pay.transcript().unwrap();
        let sig = key.sign_v2(&transcript);
        assert_matches_vector("KOC2", pk, previous, &transcript, &sig);
        assert!(verify_v2(pk, &transcript, &sig));
        assert!(!verify(pk, &transcript, &sig));
    }

    #[test]
    fn rejects_changed_fields_and_malformed_witness_lengths() {
        let (pk, transcript, sig) = from_test_vector();
        let mut changed_pk = pk;
        changed_pk[31] ^= 1;
        assert!(!verify(changed_pk, transcript, &sig));
        assert!(!verify(pk, b"another transcript", &sig));
        let mut changed = sig.clone();
        changed.sig_salt[7] ^= 1;
        assert!(!verify(pk, transcript, &changed));
        let mut changed = sig.clone();
        changed.proof[1535] ^= 1;
        assert!(!verify(pk, transcript, &changed));
        for length in [0, PROOF_BYTES - 1, PROOF_BYTES + 1] {
            let mut changed = sig.clone();
            changed.proof.resize(length, 0);
            assert!(!verify(pk, transcript, &changed));
        }
    }

    #[test]
    fn endpoint_recovery_alone_cannot_authorize_an_off_sum_digest() {
        let key = SigningKey::from_seed([7; 32]);
        let pk = key.public_key();
        let sig_salt = [0; 32];
        let transcript = b"off-sum test";
        let digits = challenge(b"KOC1/msg", &sig_salt, transcript);
        assert!(!valid_sum(&digits));
        let mut proof = Vec::new();
        for (i, digit) in digits.into_iter().enumerate() {
            proof.extend_from_slice(&chain(key.start(i as u8), digit));
        }
        assert!(!verify(pk, transcript, &Signature { sig_salt, proof }));
    }
}
