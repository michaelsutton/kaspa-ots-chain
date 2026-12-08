# Cost of an authorized payment

The ordinary KOC1 payment takes **8,749 input-script bytes and 178,846 VM script units**. The repository’s packed Lamport benchmark uses the same payment shape and takes **35,877 bytes and 1,804,921 units**. That is a 75.6% reduction in the full input script and a 90.1% reduction in metered work for these fixtures. Both spends include their actual Argent-compiled redeem scripts. The fixture funder creates a valid single-output genesis covenant from a synthetic previous outpoint. [Lamport contract](../bench/lamport.ag) · [Rust benchmark](../bench/lamport.rs)

| Metric | KOC1 payment | KOC1 terminal rollover | Packed Lamport payment |
| --- | ---: | ---: | ---: |
| Public key commitment | 32 B | 32 B | 32 B |
| Cryptographic witness including successor | 2,112 B | 2,112 B | 16,416 B |
| Compiled redeem script | 6,624 B | 6,624 B | 19,449 B |
| Full input signature script | 8,749 B | 8,749 B | 35,877 B |
| Consensus transaction size estimate | 9,036 B | 9,036 B | 36,164 B |
| Executed VM script units | 178,846 | 179,307 | 1,804,921 |
| Declared input compute budget | 17 | 17 | 180 |
| Compute mass | 11,466 | 11,466 | 54,894 |
| Transient mass | 36,144 | 36,144 | 144,656 |
| Contextual storage mass | 1,011 | 1,013 | 1,011 |
| P2SH signature-op count | 0 | 0 | 0 |
| Calculated default relay fee floor (sompi) | 1,807,200 | 1,807,200 | 7,232,800 |

An otherwise empty block fits **27 independent KOC1 payments** with these amounts. Dividing the transient mass limit of 1,000,000 by 36,144 gives room for 27 whole payments. The compute and storage limits admit 43 and 494 respectively.

The first input holds 200 KAS. Each payment sends 10 KAS, sets a fixture fee of 0.5 KAS and keeps the rest as vault change. The script authorizes the implied fee through the amounts. Storage mass depends on output values. The relay calculation uses the pinned default policy and does not predict inclusion or fees on a live node. The v1 size estimate is Rusty Kaspa's mass-accounting size. Budget units and VM script units are different quantities, and each valid input receives a free allowance before purchased budget applies. [Kaspa script pricing](https://docs.kaspa.org/programmability/script-pricing)

## What accounts for the difference

* **The fairer Lamport baseline.** The attached proposal estimates 8 KiB of selected secrets plus 16 KiB of public hashes. Our baseline sends the 8 KiB of selected secrets and only the 8 KiB of hashes for the opposite bits. It recovers the 512 ordered endpoints in eight-bit blocks and checks one flat commitment. Each result in the table comes from running this 16 KiB opening through the VM. The attachment's roughly 30 KiB all-in figure was an estimate for a different layout.
* **Signer work replaces witness bytes.** KOC1 sends 64 intermediate values (2,048 B) and a 32-byte salt. Recovering the public key costs exactly 480 chain hashes, versus Lamport's 256 hashes of selected secrets. VM work still falls because Kaspa also charges for moving data on the stack. The cost of handling a 16 KiB proof and its recovered public key matters more than the difference in these two hash counts.
* **The sum check has a cheap script implementation.** Seven digest bytes fit in one positive script integer with room for the calculation. The contract sums their high and low nibbles in parallel and uses reduction modulo 255 to extract the exact total. It checks the sum before doing the 480 hash steps. The final four bytes are zero-padded. The verifier assembles endpoint data in four groups, then hashes one flat byte string. No internal group hashes or authentication tree are needed. [Algorithm and arithmetic](cryptography.md)
* **The base trades witness against code.** A base-256 candidate needs 1,024 B of chain values, but the compiler must emit code for up to 255 steps per lane. Base 16 gave the smallest total within the seven generated alternatives. The specialized shipped implementation saves a further 812 redeem-script bytes over the generic base-16 compiler result. [Profile sweep](profiles.md)

## What raw opcodes could save

In the ordinary KOC1 input, 2,112 bytes are cryptographic fields, 6,624 are the redeem script, and 13 are entry selection and push framing. Hand assembly could target the cost of stack manipulation, branching, repeated slicing and argument handling. It would carry the same 2,112 bytes if it retained this protocol. The 480 executed native chain hashes would also remain.

A generous upper bound illustrates the room available. In a single, loop-free straight-line script using one native instruction per chain hash, the execution of 480 hashes already requires at least 480 instruction bytes. Even a fictitious verifier that spent zero bytes on every other operation could therefore save **at most 6,144 redeem-script bytes** from this implementation. Real verification must also parse the witness, check the digest and sums, authenticate the vault and enforce its outputs. This bound is deliberately loose. An expected percentage or fee saving for hand assembly would require an implementation and a measurement. All delivered contracts and benchmark variants use Argent and Silverscript.

## Reproduce

```sh
cargo run --locked
cargo run --locked -- --lamport
```

Measured with Rust 1.97.1, Argent commit `427df7f24b9f9a00dc7796f99930e2ee95c0c44b`, Silverscript 1.0.2, `kaspa-txscript` 2.2.0 and `kaspa-consensus-core` 2.1.0. Cargo.lock pins the published Rust packages. Local sibling Silverscript `5bad0f6` and Rusty Kaspa `68cf8a5` supplied additional implementation context. The executable links the versions in Cargo.lock.

The test suite exercises payment and rollover, independently verified OTS vectors, rejection of changes to the spend, serialized one-use reservations, and an OS-random wallet signing and assembling its transaction. The measurements exercise the real script engine with the declared per-input budget. Full-node submission, propagation, block inclusion and cryptographic audit are outside these results.
