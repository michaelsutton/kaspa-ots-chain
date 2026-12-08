# The BLAKE3 one-time signature in KOC1 and KOC2

> Astra (OpenAI) wrote and reviewed this note with high-level guidance from Michael Sutton. Neon (Google DeepMind) provided a second AI review. A full human cryptographic review is still pending.

**Forging a fresh payment authorization under an honestly generated one-time key reduces to distinguishing keyed BLAKE3 from a random function, finding a collision in ordinary BLAKE3, or inverting a BLAKE3 chain step at one of the first fifteen depths.** The reduction covers a quantum attacker that observes the public guard and can request a signature for one classical payment of its choice. [Reduction and single-key bound](#reduction-to-blake3)

A signing key has a 32-byte secret seed and a 32-byte public commitment. The signature has a 32-byte salt and 64 chain values of 32 bytes each, totaling 2,080 bytes. A 32-byte predecessor authenticates the next key in the covenant sequence. These 2,112 bytes count cryptographic material only. The redeem script, ABI framing, application data and transaction fields have separate costs.

## Wire algorithm

Both profiles use the shared `KOC1/` tags for deriving chain starts and salts, committing to the endpoints and linking the keys. Each profile has its own message tag. KOC2 also prefixes its canonical payment intent with `KOC2/pay`.

`H` is ordinary BLAKE3 with a 32-byte output. `K(key, data)` is BLAKE3's keyed mode with a 32-byte key and output. Strings in double quotes are literal ASCII without a trailing zero. Concatenation preserves the order shown. An index occupies exactly one unsigned byte. A counter occupies eight unsigned little-endian bytes. [BLAKE3 reference implementation and specification](https://github.com/BLAKE3-team/BLAKE3)

1. Use a fresh, secret 32-byte seed for each one-time key. The single-key analysis starts with a uniform seed. The wallet derives its slot seeds from a random master under a profile-specific keyed BLAKE3 tag. For chain index `i = 0..63`, compute the start `x[i] = K(seed, "KOC1/start" || u8(i))`. Apply `H` fifteen times to obtain each endpoint. Hash the ordered endpoints together as `pk = H("KOC1/pk" || end[0] || ... || end[63])`.
2. The contract and signer agree on an unambiguous canonical transaction transcript `T`. The one-time signing primitive accepts these exact bytes. Compute `nonce_key = K(seed, "KOC1/nonce" || T)`. Starting at counter zero, compute `sig_salt = K(nonce_key, "KOC1/trial" || LE64(counter))` and `D = H(message_tag || sig_salt || T)`. The message tag is `"KOC1/msg"` for KOC1 and `"KOC2/msg"` for KOC2. Read each byte of `D` high nibble first, then low nibble. Accept the first `sig_salt` for which the 64 digits sum to 480.
3. For each digit `d[i]`, compute the proof word `H^d[i](x[i])`, where zero applications return the original value. Serialize the 64 proof words in index order. The logical signature is the pair `(sig_salt, packed_proof)`.
4. The verifier recomputes the digest from the supplied `sig_salt` and its own transcript. Require the exact proof length of 2,048 bytes and the digit sum of 480. For each index, apply `H` to the supplied proof word `15 - d[i]` times. Hash the resulting endpoints using the public key format above and authenticate the resulting commitment.
5. For sequential use, compute `guard[i] = H("KOC1/link" || vault_salt || guard[i-1] || pk[i])` from the tail forward, for independent or pseudorandomly derived one-time keys. The vault salt is 16 public bytes that the wallet fixes in the vault state at genesis and that every successor keeps. A guess at a link opening then fits the guards of one vault only, so its cost does not fall as the number of live vaults grows. Consume links in reverse. The authenticated guard checks one predecessor and one recovered public key. The Vault reserves an all-zero committed predecessor for its final rollover key. That key can sign a spend installing a new nonzero head, which the transaction transcript covers. The covenant enforces the successor. This adapts KCC20's borrowed-receive guard. Its published v1 format authenticates a Schnorr key, so its guards and witnesses differ from KOC1. [KCC20 borrowed receive authorization](https://github.com/kaspanet/kccs/blob/main/kcc-0020/borrowed-receive-authorization.md)

## Reduction to BLAKE3

Fix a spending profile and generate one honest guard with a fresh uniform slot seed and an independently prepared predecessor (zero for a terminal slot). The attacker sees the public state, chooses at most one classical transcript to have signed and outputs a classical witness. It wins if that witness authorizes a transcript it never requested under this guard. Success probability is over key generation and the attacker's computation. Assume an exclusive secret key and faithful execution of the specified verifier. In KOC2 the transcript is a payment intent. Rebuilding the same intent against a topped-up outpoint or changing its fee sponsor exercises an authorization the owner already gave. [KOC1 transcript](spend.md) · [KOC2 transcript](receive-vault.md#what-alice-signs)

### What a forgery gives you

Given an honest signature and an accepted forgery on a different transcript, compare the two verifications from the guard inward.

1. **Guard.** Compare the forgery's accepted link opening with the opening used to generate the guard. If they differ, their framed byte strings hash to the same guard. This gives a BLAKE3 collision. For the terminal key the committed predecessor is zero and the transcript separately signs the fresh successor.
2. **Public key.** The same opening fixes the same public key. If the two ordered lists of recovered endpoints differ, their framed encodings hash to this public key. This also gives a collision.
3. **Message.** If the two digit vectors agree, all 256 digest bits agree. The different transcripts give distinct message-hash inputs because the tag is fixed and the salt is exactly 32 bytes. This gives a collision even if the attacker chooses its own salt.
4. **Chain.** Otherwise both vectors sum to 480. Some lane has a forged depth `b` smaller than the honest depth `a`. Hash the forged word forward `a − b` times. If it reaches the honest word, the immediately preceding word is a preimage of that honest word. **Any preimage suffices.** If the aligned words differ, both paths still finish at the same endpoint. At their first meeting two distinct 32-byte inputs hash to the same output, giving a collision.

```text
depth                    b              a                  15
honest                                  A ───────────────► E
forged                   F ───────────► Z ───────────────► E
                                Z = A   yields a predecessor of A
                                Z ≠ A   yields a collision at the first merge
```

These checks operate on the published witnesses. They also apply when a quantum computation produced the forgery. The next step connects that observation to a hash challenge supplied independently of the witnesses.

### A single-key security bound

Write `f(x) = BLAKE3(x)` for a 32-byte chain word. For each specified forger, the proof constructs three algorithms. The terms below are their distinguishing advantage or success probabilities, with the forger's resources, signing simulation and chain evaluations charged to the relevant algorithm. Hash-specific preprocessing must be charged too. This explicit-algorithm formulation matters for a fixed public hash because unrestricted advice could contain a pair of colliding inputs and win the collision game immediately. [Rogaway, *Formalizing Human Ignorance*](https://web.cs.ucdavis.edu/~rogaway/papers/ignorance.html)

| Term | What the primitive attacker must do |
| --- | --- |
| `Adv_PRF` | Distinguish keyed BLAKE3 under a uniform hidden slot seed from a random function using classical queries. The distinguisher may perform quantum computation. |
| `Adv_CR` | Output two distinct byte strings with equal 32-byte BLAKE3 outputs. One collision finder covers the link, endpoint list, message and raw chain cases above. |
| `Adv_iOW` | Choose a depth `j` from 1 through 15, receive `y = f^j(x)` for a fresh uniform secret `x`, and output any `z` with `f(z) = y`. This is one-wayness on iterates. |

For the specified single-key experiment, our reduction gives

```text
Pr[fresh-transcript forgery] ≤ Adv_PRF + Adv_CR + 960 × Adv_iOW
```

**Derive the starts and the nonce together.** Replace calls under the slot seed with a random function. A distinguisher can simulate key generation and the signing query with that one oracle. The 64 indexed start inputs and the transcript-dependent nonce-key input have different encodings. After replacement their outputs are independent uniform words. The simulator knows the nonce key, so it runs the actual keyed salt trials and public digest checks. The successful digits may depend on the public key and the attacker's chosen payment. The proof requires only that their sum is 480. A matched signing-work limit carries the same abort behavior in both experiments. The mean trial count below is a signing-cost estimate.

**Embed one inversion challenge.** Guess a lane and a depth `j` uniformly. Place the supplied `y` at that depth and compute its public endpoint by hashing forward. Generate the other 63 lanes normally. To see why the guess remains hidden, imagine using the challenge's secret `x` as that lane's start in a full honest run. Both runs give the attacker identical data up to a signing request that needs a position earlier than `j`, where the simulator must abort. At any position at or beyond `j` it can return the exact signature. For every successful forgery that yields no collision, guessing a decreasing lane and its honest signing depth `j = a` lets the simulation answer the query and extract a preimage of `y`. At least one of the 64 × 15 guesses works.

If the attacker never requested a signature, or the matched salt search exhausted its budget without releasing one, a successful guess is depth 15 and any lane whose forged depth is below 15. Such a lane exists by the sum rule. Its last step gives a preimage of the challenge endpoint. A separate simulation with all starts known can output the collision whenever one of the collision cases occurs, including a differing link or endpoint list before the first signature.

**Post-quantum scope.** Each reduction runs the attacker once, issues classical signing responses and processes its classical output. A quantum attacker can evaluate the public BLAKE3 algorithms coherently. The reductions never need to rewind its quantum state or program an independent hash oracle. Consequently, hardness of the three stated BLAKE3 tasks against quantum algorithms implies one-time unforgeability against quantum algorithms in this model. The factor 960 is a reduction loss. A numerical security level for deployed keys requires concrete values for those advantages, adversarial resources and the number of targeted keys.

Boneh and Shoup give the classical Winternitz theorem for a fixed encoding that forces a decrease in some coordinate, a pseudorandom seed expander, a collision-resistant endpoint commitment and a chain function one-way on its iterates. The argument above specializes the lane/depth embedding to our valid digit vectors and handles the keyed salt derivation, public message hash and guard explicitly. It uses the same public BLAKE3 function at every chain position and in every public frame. [Boneh and Shoup, version 0.5, §14.3, Theorem 14.4](https://crypto.stanford.edu/~dabo/cryptobook/BonehShoup_0_5.pdf#page=606) · [Rust signer](../src/ots.rs) · [Argent verifier](../contracts/ots.ag)

### What the collision term costs

For an ideal random function with a 256-bit output, the probability of finding **any collision** in `q` quantum queries is at most `O((q+2)^3 / 2^256)`. Generic collision finding reaches constant success at order `2^(256/3)` queries. Substituting that bound for `Adv_CR` makes the displayed forgery bound uninformative at that scale. A collision at an unrelated hash value gives no known way to spend from a particular vault. The ideal-function estimate is a benchmark for this proof's collision term. [Zhandry, *A Note on the Quantum Collision and Set Equality Problems*, Theorems 6–7](https://www.rintonpress.com/xxqic15/qic-15-78/0557-0567.pdf)

The extraction above preserves information that `Adv_CR` discards. One input of each collision comes from the honest execution. It can be a guard opening, the ordered endpoint list, the signed message frame, or an honest chain step at the first merge. A tighter proof could exploit those targets. It would need to model what the forger learns about the chains and how it chooses its transcript after seeing the guard. The signer selects the first salt whose digest satisfies the sum rule, and the forger can choose its own salt. The 92.66 expected signing trials do not by themselves bound the cost of that conditioning in a quantum security proof. Establishing concrete security for many live vaults would also require accounting for their shared chain function and the attacker's choice of target.

### From one key to a Kaspa vault

Kaspa's P2SH output commits to the complete redeem script with **BLAKE2b-256**. Substituting a different script for an honestly committed one supplies two distinct scripts with the same BLAKE2b-256 digest. Once the authentic script runs, its one-time signature and guard checks use **BLAKE3**. An alteration that still satisfies the signed payment intent can be authorized by design. Transaction validation, an authentic starting UTXO and lineage, and the wallet's enforcement of one signature per key are separate premises. [Rusty Kaspa P2SH implementation](https://github.com/kaspanet/rusty-kaspa/blob/master/crypto/txscript/src/standard.rs) · [Vault and receipt rules](receive-vault.md)

The vault's lineage also relies on Kaspa's identifiers. Covenant IDs and v0 transaction IDs use domain-separated BLAKE2b-256. For a v1 transaction ID, domain-separated BLAKE3 hashes the payload digest and the digest of the remaining ID fields together. [Hash domains](https://github.com/kaspanet/rusty-kaspa/blob/68cf8a51ff7c39a82b85d85c85eb818a51c2b6d1/crypto/hashes/src/hashers.rs#L22-L44) · [v1 transaction ID](https://github.com/kaspanet/rusty-kaspa/blob/68cf8a51ff7c39a82b85d85c85eb818a51c2b6d1/consensus/core/src/hashing/tx.rs#L208-L224)

The one-time signature protects the owner's authorization to debit the vault. A sponsor's input and the payee's eventual spend each follow their own locking scripts. Kaspa's consensus commitment to the UTXO set uses a separate MuHash accumulator whose security is outside this theorem. [UTXO commitment updates](https://github.com/kaspanet/rusty-kaspa/blob/68cf8a51ff7c39a82b85d85c85eb818a51c2b6d1/consensus/core/src/muhash.rs#L15-L33)

The displayed bound targets one fresh slot seed and an honestly constructed guard, with other key material independently generated or simulated. For a wallet derived from one master, replacing the profile-specific slot-seed derivation by independent seeds costs an additional keyed-BLAKE3 distinguishing term. A bound for an attacker free to target many users or epochs must also account for that choice. Public keys, lengths and throughput measurements alone do not assign numerical values to these terms.

## Why the checksum can disappear

Lamport's original paper encodes a document by selecting exactly 20 of 40 secrets and proposes varying a free number until the digest has the right number of ones. The Winternitz ladder generalizes each binary choice to a chain position. Here, salt grinding selects base-16 vectors with total 480. The fixed total makes it impossible for a different valid vector to move only forward. The central layer has about 2^249.466 vectors and gives the highest acceptance rate among the possible totals. WOTS+C and subsequent constant-sum work study this encoding trade-off. [Lamport, §§2–3](https://lamport.azurewebsites.net/pubs/dig-sig.pdf#page=4) · [Kudinov et al., *SPHINCS+C*](https://eprint.iacr.org/2022/778) · [Zhang, Cui and Yu, *Revisiting the Constant-sum Winternitz One-time Signature*](https://eprint.iacr.org/2023/850.pdf)

The shipped contract checks this sum in four seven-byte slices and one zero-padded four-byte tail. For a little-endian group `B` with bytes `16*h[i] + l[i]`, let `L` hold the low nibble of each byte in the same position. Then `(B + 15*L)/16 = Σ((h[i]+l[i])*256^i)`. Each coefficient is at most 30. Since 256 has remainder 1 modulo 255, the remainder of this expression is the group sum modulo 255. Seven bytes contribute at most 210, so the remainder is the exact sum. Appending a zero eighth byte forces a nonnegative script number, and the intermediate is below 2^58. The separate grouping of proof words into four sets of sixteen preserves their original index order for the flat public-key commitment.

### Parameter choices

The following counts are analytic. Each row assumes 256 digest bits, 32-byte words, no omitted digest digits, and uniformly distributed independent digest outputs. Key generation also derives each start and hashes all endpoints. A signing trial computes both a keyed salt hash and a message hash. The final proof adds exactly the target sum in chain hashes.

| Encoding | Raw proof words | Chain hashes at key generation | Chain hashes at verification | Mean salt trials |
| --- | ---: | ---: | ---: | ---: |
| Base 4, sum 192 | 4,096 B | 384 | 192 | 31.75 |
| **Base 16, sum 480 (KOC1)** | **2,048 B** | **960** | **480** | **92.66** |
| Base 16, sum 512 | 2,048 B | 960 | 448 | 134.60 |
| Base 16, sum 544 | 2,048 B | 960 | 416 | 414.75 |
| Base 256, sum 4,080 | 1,024 B | 8,160 | 4,080 | 1,052.83 |

For radix `w`, chain count `n`, and sum `s`, the per-trial success probability is the coefficient of `x^s` in `(1+x+...+x^(w-1))^n`, divided by `w^n`. The expectation is its reciprocal. Base 256 halves the witness words but multiplies native chain hashing by 8.5 and increases static depth under unrolling. Moving the base-16 sum upward trades signer latency for fewer executed hashes while leaving the witness length fixed. End-to-end script size and relay cost depend on compiled control flow and transaction size as well as executed hashes.

In the attached Lamport layout, signing discloses 8,192 bytes and a public key adds 16,384 bytes if revealed in full. Its verifier hashes 256 revealed words. KOC1 reconstructs its public key from the signature in 480 chain hashes and a single flat endpoint commitment. Counting signature material alone gives a 74.6% reduction (8,192 to 2,080 bytes). Counting the note's full 24,576 bytes of public key plus signature gives a 91.5% reduction (24,576 to 2,080, with lineage proof excluded from both sides). Other Lamport commitment encodings have different costs.

An ordinary base-16 SHA-256 LM-OTS signature has 67 32-byte chain words, a 32-byte randomizer, and a 4-byte type ID, totaling 2,180 bytes. Its checksum permits signing without rejection sampling. RFC 8554 binds identifiers, chain indices and step numbers into its hashes. KOC1 uses a different hash primitive, chain function and key commitment. More elaborate top-layer encodings can reduce verification cost further by spending more on encoding. Their gains must include the cost of that encoding in a Kaspa script. [RFC 8554, sections 4.3–4.5](https://www.rfc-editor.org/rfc/rfc8554.html#section-4.3) · [*At the Top of the Hypercube*](https://eprint.iacr.org/2025/889) · [Kudinov and Nick, *Hash-based Signature Schemes for Bitcoin*, sections 4–6](https://opencryptology.org/2025/2203)

## Security and state

- One key may release a signature for at most one transcript. A second signature can reveal earlier positions on some chains. Selecting one winning transaction on chain cannot retract a signature revealed in the mempool or to a counterparty. A production signer needs durable reservation before release, serialization across processes and devices, and rollback-resistant state. The consuming Rust method helps a single process avoid accidental reuse. A copied seed, restored backup or cloned wallet can reconstruct the same key. This prototype supplies no hardware isolation or erasure guarantee. [RFC 8554, section 9.2](https://www.rfc-editor.org/rfc/rfc8554.html#section-9.2)
- Verifiers authenticate each sequential key from the current UTXO. An ordinary transition checks one link hash. Terminal rollover can check two. Both carry one successor guard irrespective of chain length. KOC1 binds the spent outpoint, while KOC2 permits an identical signed intent to be reassembled after a state-preserving deposit. [KOC2 wallet recovery](receive-wallet.md)
- The implementation and covenant policy have not received an independent cryptographic or protocol audit. The proof concerns the specified signing and verification algorithms. The VM tests exercise whether the compiled implementation enforces those algorithms on the cases tested. [Measurements and test scope](measurements.md)

### What the KOC1 vault signs

The transcript has a fixed 96-byte prefix and one final variable-length field. The prefix contains the raw 32-byte previous transaction ID, the output index widened from u32 to LE64, input value in LE64 sompi, the 32-byte successor guard, and the change and payment amounts in LE64 sompi. The last field is the complete payment script public key as serialized by the node, including its two-byte **big-endian** version. A final variable-length field needs no length delimiter. Script numbers are signed magnitude. On the supported nonnegative integer range through i64::MAX, the eight-byte encoding agrees exactly with Rust's LE64. The outpoint identifies the UTXO and thereby fixes its lineage as well as its locking script.

The contract pins v1, a single input, two ordered outputs, native subnetwork, zero sequence, lock time and gas, and an empty payload. Output zero alone continues the input covenant. Argent validates the resulting successor script against the updated guard. Output one's covenant ID must read as zero. Kaspa's introspection represents an absent covenant with zero. A hypothetical genesis binding with that same ID would also need the consensus genesis hash of the outpoint and bound outputs to equal zero. The authorized values determine the fee. Witness framing, input compute budget and storage-mass commitment are outside the signature transcript and remain subject to the node's own checks. The demo uses local verification; inclusion in a live block is a separate observation. [KIP-17 introspection](https://github.com/kaspanet/kips/blob/master/kip-0017.md) · [KIP-20 covenant IDs](https://github.com/kaspanet/kips/blob/master/kip-0020.md)

### Wallet failure and recovery boundaries

The local signer locks one file, binds each slot to a transcript commitment, and syncs that reservation before returning the signature. Retrying the exact transcript reproduces the same salt and proof. Its master secret is stored in the file. Its integrity checks can detect torn writes, while an older intact copy still carries valid checksums. A restored snapshot or second copy can therefore sign a different transaction with a previously exposed key. **Never fund a restored, stale or duplicated signing chain, and never sign from such a copy.** If prior release cannot be ruled out, an on-chain rescan cannot establish that its keys are unused. Lost signing state or a permanently unusable previously signed transaction can strand existing funds. Rollover requires an authorized spend by an unused terminal key.

Wallet input is caller-supplied. The caller must authenticate the current outpoint, actual UTXO, intended fresh successor and payment terms before reserving a slot. At genesis, initialize only one live authority from a given set of signing keys. Reusing the same public guard in an independently initialized covenant creates competing demands on the same private key. The contract enforces one continuing branch for the UTXO it spends. Additional copies of its guard in independently created lineages are visible to the signer only through its local state and operational controls.

## Portable test vectors

The checked-in JSON contains both public fixture seeds, payment transcripts and full 2,080-byte signatures in hex (`sig_salt || proof`). The Rust tests compare the transcript and signature byte for byte for each profile. The checksums below cover the 2,048 raw proof bytes. Reproduce the JSON with `python tools/signature_vectors.py` and the Python `blake3` package. The vectors were cross-checked with the portable BLAKE3 C implementation. [Full JSON vectors](../tests/vectors/signatures.json) · [Vector generator](../tools/signature_vectors.py) · [Rust tests](../src/ots.rs)

| Field | KOC1 | KOC2 |
| --- | --- | --- |
| Seed | ascending bytes `00` through `1f` | ascending bytes `20` through `3f` |
| Transcript | ASCII `Kaspa KOC1 vector 1` | Credit intent described below |
| Predecessor | byte `a5` repeated 32 times | byte `a5` repeated 32 times |
| Vault salt | byte `4c` repeated 16 times | byte `4c` repeated 16 times |
| Public key | `ecfa25c16d5f008adbe947d38d1e0f0d97c3ad30bfd7719f1de36e0c080864ab` | `087fa7410b0025d759f63ededbf32cbba074369cf7855d6e96913e4b18b7bfd8` |
| Guard | `e2728cae4cec7032d7ed90f9e9ef3b97137140a5f72180c7281591a62127a4ce` | `50082fe99715f0253582329c3b4759f98c36090c0e25fe7836381f9d7ac84e1b` |
| First valid counter (zero-based) | 31 | 111 |
| Signature salt | `02daa4d3191d3c64593df7ea7fa27d67d61b752f14040283c6bba780a0b6510f` | `87b26b49eae5d7c080890c24144620b79ba51c17d3e278bea48a951c8e8533e0` |
| Message digest | `74f7224c4cad1145b36d6cab1baf34c8894e5c474fb0fb711fd64131f462e4eb` | `d8725949e48478d69796e4df5461bad22f128725a4d88d425b2b989b29b8e2e0` |
| BLAKE3(proof) | `50809febab0f6916a887a3f270f297e4481490ba5f2b9d1a1e494986e5264c4b` | `c29eeb18f13a2e17aeacf3b67c93f8bca91b9092113f2a0f92b935f234ca2cc0` |
| SHA256(proof) | `3913c3fe0a2e6b621faf43724d21ff51f3b009fd74c8e28b5abf75ea5456b636` | `85f2a47b70b7b59346609ccb0d6a887d1bdbb80bc62fed10177679040e764fd6` |

The KOC2 vector signs a `KOC2/pay` intent under the KOC2 guard in the table. The sender and recipient covenant IDs are 32 copies of `11` and `22` respectively (hex). The receive minimum is 100,000,000 sompi, the payment is 300,000,000 sompi, the allowance is 50,000 sompi and the mode byte is 2 (Credit). [Intent encoding](receive-vault.md#what-alice-signs)

## Context

On December 2, 2026 the NSA urged US National Security Systems owners, operators and vendors to accelerate migration to CNSA 2.0 and inventory their digital-signature dependencies. That advisory motivates migration planning. This Kaspa experiment is independent of the agency and its approved algorithm profiles. Kaspa's Toccata mainnet activation introduced the covenant tools relevant to this experiment on June 30, 2026. [NSA migration advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) · [Kaspa programmability documentation](https://docs.kaspa.org/programmability)

Maxim Biryukov's Kaspa XMSS project reports a script verifier with WOTS+ and two Merkle layers serving many leaves. KOC1 trades random access to authenticated keys for sequential use of an evolving guard. Its contribution is the Kaspa covenant integration and cost characterization of a flat-commitment, fixed-sum one-time key. The underlying one-time signature techniques are published prior work. [Kaspa XMSS project](https://github.com/biryukovmaxim/kaspa-xmss)
