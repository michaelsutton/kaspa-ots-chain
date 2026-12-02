//! Fixed-sum, base-16 one-time signatures for the KOC1 and KOC2 covenants.
//! The security assumptions and exact encodings are in `docs/cryptography.md`.

pub type Word = [u8; 32];

pub const CHAINS: usize = 64;
pub const TARGET_SUM: u16 = 480;
pub const PROOF_BYTES: usize = CHAINS * 32;
const CHAIN_END: u8 = 15;

/// A single-use signing handle. Reconstructing it from a reused seed bypasses
/// the type-level protection. A wallet must durably retire the key before release.
pub struct SigningKey {
    seed: Word,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub salt: Word,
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

fn challenge(domain: &[u8], salt: &Word, transcript: &[u8]) -> [u8; CHAINS] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(salt);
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
    hasher.update(b"KCO1/pk");
    hasher
}

impl SigningKey {
    /// Import 32 secret, uniformly random bytes dedicated to this key.
    pub fn from_seed(seed: Word) -> Self {
        Self { seed }
    }

    fn start(&self, index: u8) -> Word {
        keyed_hash(&self.seed, &[b"KCO1/start", &[index]])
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
        self.sign_in_domain(b"KCO1/msg", transcript)
    }

    /// Sign a KOC2 vault intent. Dedicate the seed to exactly one profile.
    pub fn sign_v2(self, transcript: &[u8]) -> Signature {
        self.sign_in_domain(b"KCO2/msg", transcript)
    }

    fn sign_in_domain(self, domain: &[u8], transcript: &[u8]) -> Signature {
        let nonce_key = keyed_hash(&self.seed, &[b"KCO1/nonce", transcript]);
        for attempt in 0..=u64::MAX {
            let salt = keyed_hash(&nonce_key, &[b"KCO1/trial", &attempt.to_le_bytes()]);
            let digits = challenge(domain, &salt, transcript);
            if valid_sum(&digits) {
                let mut proof = Vec::with_capacity(PROOF_BYTES);
                for (index, digit) in digits.into_iter().enumerate() {
                    proof.extend_from_slice(&chain(self.start(index as u8), digit));
                }
                return Signature { salt, proof };
            }
        }
        panic!("exhausted all 2^64 fixed-sum signature nonce trials");
    }
}

/// Authenticate this one-time public key and its predecessor guard together.
pub fn link(previous: Word, pk: Word) -> Word {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"KCO1/link");
    hasher.update(&previous);
    hasher.update(&pk);
    *hasher.finalize().as_bytes()
}

pub fn verify(pk: Word, transcript: &[u8], sig: &Signature) -> bool {
    verify_in_domain(b"KCO1/msg", pk, transcript, sig)
}

pub fn verify_v2(pk: Word, transcript: &[u8], sig: &Signature) -> bool {
    verify_in_domain(b"KCO2/msg", pk, transcript, sig)
}

fn verify_in_domain(domain: &[u8], pk: Word, transcript: &[u8], sig: &Signature) -> bool {
    if sig.proof.len() != PROOF_BYTES {
        return false;
    }
    let digits = challenge(domain, &sig.salt, transcript);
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
        let transcript = b"Kaspa KCO1 vector 1";
        (key.public_key(), transcript, key.sign(transcript))
    }

    #[test]
    fn matches_independent_portable_blake3_vector() {
        let (pk, transcript, sig) = from_test_vector();
        assert_eq!(
            blake3::Hash::from(pk).to_string(),
            "e2a96d8d72d1f7846c7a04c2dfaba76b847895986cc64c65ca745a854b09ee6c"
        );
        assert_eq!(
            blake3::Hash::from(link([0xa5; 32], pk)).to_string(),
            "386fb3b96319145ae2288a1e21b666e33fe3f99f40539303161a47a24008b383"
        );
        assert_eq!(
            blake3::Hash::from(sig.salt).to_string(),
            "4de2741c8b1891d4eae2f9e9a4a8d4c47f9d7fabe3aa2e4b6b20caf8525b8b86"
        );
        assert_eq!(
            blake3::hash(&sig.proof).to_string(),
            "f514107f4525038d41a846d7632f685e2ca7f2c163f4acf8adc4337ca0ee79a3"
        );
        assert_eq!(sig.proof.len(), PROOF_BYTES);
        assert!(verify(pk, transcript, &sig));
    }

    #[test]
    fn rejects_changed_fields_and_malformed_witness_lengths() {
        let (pk, transcript, sig) = from_test_vector();
        let mut changed_pk = pk;
        changed_pk[31] ^= 1;
        assert!(!verify(changed_pk, transcript, &sig));
        assert!(!verify(pk, b"another transcript", &sig));
        let mut changed = sig.clone();
        changed.salt[7] ^= 1;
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
        let salt = [0; 32];
        let transcript = b"off-sum test";
        let digits = challenge(b"KCO1/msg", &salt, transcript);
        assert!(!valid_sum(&digits));
        let mut proof = Vec::new();
        for (i, digit) in digits.into_iter().enumerate() {
            proof.extend_from_slice(&chain(key.start(i as u8), digit));
        }
        assert!(!verify(pk, transcript, &Signature { salt, proof }));
    }
}
