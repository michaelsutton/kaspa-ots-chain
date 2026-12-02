# Kaspa Chain OTS

A Kaspa vault can authorize a payment to a payee chosen **after funding**, using a 32-byte secret seed per one-time key and a 32-byte guard on the vault. Each spend discloses **2,112 bytes of cryptographic material**. The verifier recovers the public key from the signature and advances to the next guard. There is no Merkle path.

The repository contains an Argent contract, its generated SilverScript, a Rust signer, an offline transaction builder, and an executable Lamport comparison. The demo runs a genesis transaction and two linked payments through Rusty Kaspa's budgeted script engine. Both vault payments use hash-based authorization. Funding and payee scripts in the demo use public, disposable fixtures.

| Ordinary payment, same inputs and output values | Chain OTS | Packed Lamport |
| --- | ---: | ---: |
| Cryptographic witness with successor guard | 2,112 B | 16,416 B |
| Complete input script | **8,711 B** | **35,842 B** |
| Metered script units | **178,624** | **1,804,520** |

The Lamport comparison transmits only the opposite public hash for each revealed secret. Against that baseline the full input is **75.7% smaller**, including the verifier. [Measurements and reproducible comparison](docs/measurements.md)

## Run it

Rust 1.94 or newer and the pinned Argent checkout are required. This repository uses the following sibling layout. In the existing Kaspanet workspace it is already present.

```text
workspace/
  argent-lang/argent/
  kaspa-chain-ots/
```

To recreate the dependency, run the following in the workspace directory.

```sh
git clone https://github.com/argent-lang/argent argent-lang/argent
git -C argent-lang/argent checkout 427df7f24b9f9a00dc7796f99930e2ee95c0c44b
```

Run the demo, the baseline and the tests inside `kaspa-chain-ots`.

```sh
cargo run --locked
cargo run --locked -- --lamport
cargo test --locked
```

The first command compiles the Argent vault and prints the redeem-script size, transaction size estimate, script units and mass for both payments. The second compiles and executes the comparison vault with the same transaction shape. The build writes portable compiler artifacts and plain SilverScript under `build/`. A cached workspace can use `--offline --target-dir ../argent-lang/argent/target` as Cargo options.

## How one payment works

1. **Prepare keys.** For each one-time key, derive 64 pseudorandom secret starts from its seed and hash each forward 15 times. Hash the 64 endpoints in order to get a 32-byte public key. Link each public key to its predecessor guard, starting from a zero tail. Fund exactly one authority UTXO at the resulting head.
2. **Choose a payment.** The signer encodes the actual spent outpoint, input value, successor guard, retained value, payment value and versioned payee script. It searches for a salt that makes the 64 hexadecimal digits of the transaction digest sum to 480. It reveals one intermediate value per chain.
3. **Verify and advance.** The contract reconstructs the same digest from the transaction. It checks the digit sum, finishes the 64 chains in exactly 480 hash steps, recovers the public key, and authenticates it against the current guard. Output 0 keeps the vault program and covenant lineage. Output 1 pays the signed destination.
4. **Renew.** An ordinary slot must install its committed predecessor. The final slot, identified by a commitment to the zero tail, can sign a fresh nonzero chain head. This supports repeated use without a tree or an ever-growing membership proof.

The signature itself is 2,080 bytes for the 64 chain values and salt. The remaining 32 bytes select the successor. [Assessment of potential savings from raw opcodes](docs/measurements.md#what-raw-opcodes-could-save)

## Where to look

| Question | Source |
| --- | --- |
| What exactly does the chain enforce? | [Argent vault](contracts/chain_vault.ag) · [generated SilverScript](contracts/generated/Vault.sil) · [transaction profile](docs/spend.md) |
| How are secrets generated and signatures verified? | [Rust implementation](src/ots.rs) · [algorithm, test vector and literature](docs/cryptography.md) |
| How do I use my own disposable keys? | [Offline signer, reservation journal and transaction assembly](docs/wallet.md) |
| Why use hexadecimal digits? | [Seven-radix compiler comparison](docs/profiles.md) |
| How much does this save over Lamport? | [Measured comparison](docs/measurements.md) · [Lamport verifier](bench/lamport.ag) |

## Status

This is an **unaudited post-quantum signature candidate**. Fixed-sum Winternitz encoding is published prior work. The contribution here is the integration with Kaspa's sequential covenant guard, an explicit payment policy, a durable one-use signer, and reproducible compiler and VM measurements. The compact, untweaked BLAKE3 chain has no claimed concrete post-quantum security level. Restoring an old signing file can disclose a second signature under an already-used key.

Kaspa documents Toccata mainnet activation on June 30, 2026 at DAA score 474,165,565. All transactions reported here were executed locally. On December 2, 2026 the NSA urged US National Security Systems to accelerate migration to CNSA 2.0. That advisory supplies the migration context. This independent experiment has no CNSA approval. [Kaspa programmability](https://docs.kaspa.org/programmability) · [NSA announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
