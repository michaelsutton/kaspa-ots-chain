# The one-time signature in KCO1

A signing key has a 32-byte secret seed and a 32-byte public commitment. The signature has a 32-byte salt and 64 chain values of 32 bytes each, totaling 2,080 bytes. A 32-byte predecessor authenticates the next key in the covenant sequence. These 2,112 bytes count cryptographic material only. The redeem script, ABI framing, application data and transaction fields have separate costs.

## Wire algorithm

`H` is BLAKE3 with a 32-byte output. `K(key, data)` is BLAKE3 keyed hashing with a 32-byte key and output. Strings in double quotes are literal ASCII without a trailing zero. Concatenation preserves the order shown. An index occupies exactly one unsigned byte. A counter occupies eight unsigned little-endian bytes.

1. Generate a uniform, secret, independent 32-byte seed for each one-time key. For chain index `i = 0..63`, compute the start `x[i] = K(seed, "KCO1/start" || u8(i))`. Apply `H` fifteen times to obtain each endpoint. Hash the ordered endpoints together as `pk = H("KCO1/pk" || end[0] || ... || end[63])`.
2. The contract and signer agree on an unambiguous canonical transaction transcript `T`. The one-time signing primitive accepts these exact bytes. Compute `nonce_key = K(seed, "KCO1/nonce" || T)`. Starting at counter zero, compute `salt = K(nonce_key, "KCO1/trial" || LE64(counter))` and `D = H("KCO1/msg" || salt || T)`. Read each byte of `D` high nibble first, then low nibble. Accept the first salt for which the 64 digits sum to 480.
3. For each digit `d[i]`, compute the proof word `H^d[i](x[i])`, where zero applications return the original value. Serialize the 64 proof words in index order. The logical signature is the pair `(salt, packed_proof)`.
4. The verifier recomputes the digest from the supplied salt and its own transcript. Require the exact proof length of 2,048 bytes and the digit sum of 480. For each index, apply `H` to the supplied proof word `15 - d[i]` times. Hash the resulting endpoints using the public key format above and authenticate the resulting commitment.
5. For sequential use, compute `guard[i] = H("KCO1/link" || guard[i-1] || pk[i])` from the tail forward, for independent or pseudorandomly derived one-time keys. Consume links in reverse. The authenticated guard checks one predecessor and one recovered public key. The Vault reserves an all-zero committed predecessor for its final rollover key. That key can sign a spend installing a new nonzero head, which the transaction transcript covers. The covenant enforces the successor. This adapts KCC20's borrowed-receive guard. Its published v1 format authenticates a Schnorr key, so its guards and witnesses differ from KCO1. [KCC20 borrowed receive authorization](https://github.com/kaspanet/kccs/blob/main/kcc-0020/borrowed-receive-authorization.md)

## Why the checksum can disappear

Starting from a disclosed chain value, anyone can hash forward. For two distinct equal-sum digit vectors, at least one position moves toward the start and at least one moves toward the end. Consequently, forward advancement alone cannot turn one valid digest vector into another. Reaching the same vector with a different transaction and salt invokes the security of the message hash. An adversary could also target a different vector of recovered endpoints with the same public key or a different authenticated link. This is the rationale for the construction. A concrete security reduction for this exact parameterization and unkeyed chain function remains open.

The fixed sum is the WOTS+C rejection-sampling idea. Bos–Chaum constant-weight encoding and subsequent constant-sum work characterize the antichain. The central layer has the largest cardinality among the constant-sum layers, making it a convenient choice for fast signing. It has about 2^249.466 distinct accepted digest vectors. This count describes the encoding and must not be read as a security level. [Kudinov, Hülsing, Ronen and Yogev, *SPHINCS+C*](https://eprint.iacr.org/2022/778) · [Zhang, Cui and Yu, *Revisiting the Constant-sum Winternitz One-time Signature*](https://eprint.iacr.org/2023/850.pdf)

The shipped contract checks this sum in four seven-byte slices and one zero-padded four-byte tail. For a little-endian group `B` with bytes `16*h[i] + l[i]`, let `L` hold the low nibble of each byte in the same position. Then `(B + 15*L)/16 = Σ((h[i]+l[i])*256^i)`. Each coefficient is at most 30. Since 256 has remainder 1 modulo 255, the remainder of this expression is the group sum modulo 255. Seven bytes contribute at most 210, so the remainder is the exact sum. Appending a zero eighth byte forces a nonnegative script number, and the intermediate is below 2^58. The separate grouping of proof words into four sets of sixteen preserves their original index order for the flat public-key commitment.

### Parameter choices

The following counts are analytic. Each row assumes 256 digest bits, 32-byte words, no omitted digest digits, and uniformly distributed independent digest outputs. Key generation also derives each start and hashes all endpoints. A signing trial computes both a keyed salt hash and a message hash. The final proof adds exactly the target sum in chain hashes.

| Encoding | Raw proof words | Chain hashes at key generation | Chain hashes at verification | Mean salt trials |
| --- | ---: | ---: | ---: | ---: |
| Base 4, sum 192 | 4,096 B | 384 | 192 | 31.75 |
| **Base 16, sum 480 (KCO1)** | **2,048 B** | **960** | **480** | **92.66** |
| Base 16, sum 512 | 2,048 B | 960 | 448 | 134.60 |
| Base 16, sum 544 | 2,048 B | 960 | 416 | 414.75 |
| Base 256, sum 4,080 | 1,024 B | 8,160 | 4,080 | 1,052.83 |

For radix `w`, chain count `n`, and sum `s`, the per-trial success probability is the coefficient of `x^s` in `(1+x+...+x^(w-1))^n`, divided by `w^n`. The expectation is its reciprocal. Base 256 halves the witness words but multiplies native chain hashing by 8.5 and increases static depth under unrolling. Moving the base-16 sum upward trades signer latency for fewer executed hashes while leaving the witness length fixed. End-to-end script size and relay cost depend on compiled control flow and transaction size as well as executed hashes.

In the attached Lamport layout, signing discloses 8,192 bytes and a public key adds 16,384 bytes if revealed in full. Its verifier hashes 256 revealed words. KCO1 reconstructs its public key from the signature in 480 chain hashes and a single flat endpoint commitment. Counting signature material alone gives a 74.6% reduction (8,192 to 2,080 bytes). Counting the note's full 24,576 bytes of public key plus signature gives a 91.5% reduction (24,576 to 2,080, with lineage proof excluded from both sides). Other Lamport commitment encodings have different costs.

An ordinary base-16 SHA-256 LM-OTS signature has 67 32-byte chain words, a 32-byte randomizer, and a 4-byte type ID, totaling 2,180 bytes. Its checksum permits signing without rejection sampling. RFC 8554 binds identifiers, chain indices and step numbers into its hashes. KCO1 uses a different hash primitive, chain function and key commitment. More elaborate top-layer encodings can reduce verification cost further by spending more on encoding. Their gains must include the cost of that encoding in a Kaspa script. [RFC 8554, sections 4.3–4.5](https://www.rfc-editor.org/rfc/rfc8554.html#section-4.3) · [*At the Top of the Hypercube*](https://eprint.iacr.org/2025/889) · [Kudinov and Nick, *Hash-based Signature Schemes for Bitcoin*, sections 4–6](https://opencryptology.org/2025/2203)

## Security and state

- Each chain step is unkeyed BLAKE3 on exactly 32 bytes. Secret starts are keyed and indexed. The public-key, message and link frames carry distinct ASCII domain strings. Individual chain steps across lanes, positions and keys use the same function. This choice favors compact native hash expressions and exposes potential multi-target losses. WOTS+, WOTS-TW and LM-OTS proofs and parameter ratings do not transfer automatically. The complete covenant and hash profile are experimental and unaudited.
- The salt depends on the secret and complete transcript. A requester who controls candidate transactions cannot predict honest salts from transaction bytes alone. Full-length words, salt and digest address different assumptions. No bit-security rating for the whole system follows from any one length or from generic Grover preimage estimates.
- One key may release a signature for at most one transcript. A second signature can reveal earlier positions on some chains. Selecting one winning transaction on chain cannot retract a signature revealed in the mempool or to a counterparty. A production signer needs durable reservation before release, serialization across processes and devices, and rollback-resistant state. The consuming Rust method helps a single process avoid accidental reuse. A copied seed, restored backup or cloned wallet can reconstruct the same key. This prototype supplies no hardware isolation or erasure guarantee. [RFC 8554, section 9.2](https://www.rfc-editor.org/rfc/rfc8554.html#section-9.2)
- The receiver authenticates sequential keys from the current UTXO. Each step costs one predecessor and one link hash independently of chain length. Chain setup is linear. The original head alone cannot authenticate a later key without intermediate links. Releasing a differently signed replacement under an exposed key is unsafe. A strict predecessor-only transition may strand a precommitted chain if its signed transaction can no longer confirm. Preserve and rebroadcast the original transaction where applicable.
- Practical applications depend on transaction binding, complete enforcement of the authorized output terms and control of a single live lineage. An OTS verifying arbitrary bytes does not by itself provide a spending policy. The local project exercises a scoped covenant spend. A different application needs its own review of the fields it authorizes.

### What the vault signs

The transcript has a fixed 96-byte prefix and one final variable-length field. The prefix contains the raw 32-byte previous transaction ID, the output index widened from u32 to LE64, input value in LE64 sompi, the 32-byte successor guard, and the change and payment amounts in LE64 sompi. The last field is the complete payment script public key as serialized by the node, including its two-byte **big-endian** version. A final variable-length field needs no length delimiter. Script numbers are signed magnitude. On the supported nonnegative integer range through i64::MAX, the eight-byte encoding agrees exactly with Rust's LE64. The outpoint identifies the UTXO and thereby fixes its lineage as well as its locking script.

The contract pins v1, a single input, two ordered outputs, native subnetwork, zero sequence, lock time and gas, and an empty payload. Output zero alone continues the input covenant. Argent validates the resulting successor script against the updated guard. Output one's covenant ID must read as zero. Kaspa's introspection represents an absent covenant with zero. A hypothetical genesis binding with that same ID would also need the consensus genesis hash of the outpoint and bound outputs to equal zero. The authorized values determine the fee. Witness framing, input compute budget and storage-mass commitment are outside the signature transcript and remain subject to the node's own checks. The demo uses local verification; inclusion in a live block is a separate observation. [KIP-17 introspection](https://github.com/kaspanet/kips/blob/master/kip-0017.md) · [KIP-20 covenant IDs](https://github.com/kaspanet/kips/blob/master/kip-0020.md)

### Wallet failure and recovery boundaries

The local signer locks one file, binds each slot to a transcript commitment, and syncs that reservation before returning the signature. Retrying the exact transcript reproduces the same salt and proof. Its master secret is stored in the file. Its integrity checks can detect torn writes, while an older intact copy still carries valid checksums. A restored snapshot or second copy can therefore sign a different transaction with a previously exposed key. **Never fund a restored, stale or duplicated signing chain, and never sign from such a copy.** If prior release cannot be ruled out, an on-chain rescan cannot establish that its keys are unused. Lost signing state or a permanently unusable previously signed transaction can strand existing funds. Rollover requires an authorized spend by an unused terminal key.

Wallet input is caller-supplied. The caller must authenticate the current outpoint, actual UTXO, intended fresh successor and payment terms before reserving a slot. At genesis, initialize only one live authority from a given set of signing keys. Reusing the same public guard in an independently initialized covenant creates competing demands on the same private key. The contract enforces one continuing branch for the UTXO it spends. Additional copies of its guard in independently created lineages are visible to the signer only through its local state and operational controls.

## Portable test vector

The Rust module test matches a separate Python construction using the portable BLAKE3 C implementation. The public seed below is solely a test fixture. Text uses unquoted ASCII. The proof checksum covers its 2,048 raw bytes.

| Field | Value |
| --- | --- |
| Seed | ascending bytes 00 through 1f |
| Transcript | `Kaspa KCO1 vector 1` |
| Predecessor | byte a5 repeated 32 times |
| Public key | `e2a96d8d72d1f7846c7a04c2dfaba76b847895986cc64c65ca745a854b09ee6c` |
| Guard | `386fb3b96319145ae2288a1e21b666e33fe3f99f40539303161a47a24008b383` |
| First valid counter | 275 (zero-based) |
| Salt | `4de2741c8b1891d4eae2f9e9a4a8d4c47f9d7fabe3aa2e4b6b20caf8525b8b86` |
| Message digest | `7bfbf18446dd8e98b49171aea75ae0f351152ebf84753a47e967d2661b82c30a` |
| BLAKE3(proof) | `f514107f4525038d41a846d7632f685e2ca7f2c163f4acf8adc4337ca0ee79a3` |
| SHA256(proof) | `d70fb5e29c1d758c21ebf554b982b03a55f82926af05dfeb50713a58c66e5abe` |

## Context

On December 2, 2026 the NSA urged US National Security Systems owners, operators and vendors to accelerate migration to CNSA 2.0 and inventory their digital-signature dependencies. That advisory motivates migration planning. This Kaspa experiment is independent of the agency and its approved algorithm profiles. Kaspa's Toccata mainnet activation introduced the covenant tools relevant to this experiment on June 30, 2026. [NSA migration advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) · [Kaspa programmability documentation](https://docs.kaspa.org/programmability)

Maxim Biryukov's Kaspa XMSS project reports a script verifier with WOTS+ and two Merkle layers serving many leaves. KCO1 trades random access to authenticated keys for sequential use of an evolving guard. Its contribution is the Kaspa covenant integration and cost characterization of a flat-commitment, fixed-sum one-time key. The underlying one-time signature techniques are published prior work. [Kaspa XMSS project](https://github.com/biryukovmaxim/kaspa-xmss)
