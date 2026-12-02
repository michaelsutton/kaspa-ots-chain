# Kaspa Chain OTS

A Kaspa wallet can pay this vault through **one reusable deposit address**. The payer pastes a normal Kaspa address and sends KAS. The recipient can be offline. A public sweep moves the full payment into the recipient's current vault, even if the owner spent from the vault and rotated its one-time key in the meantime. Receiving consumes zero owner signatures. Sending from the vault consumes one.

```text
Ordinary wallet ── pay the stable address ──► Inbox ── sponsored sweep ──► Live vault
Covenant-aware wallet ──────────────────── direct borrowed receive ───► Live vault
```

The deposit address commits to the vault's authenticated covenant ID. Share this address with payers. The live Vault P2SH address identifies a different script that requires its input to carry a covenant binding. The Inbox redeem script is **102 bytes**. The measured sponsored sweep fits **32 times per otherwise empty block** for independent vaults. [Deposit address, wallet workflow and measurements](docs/deposit-inbox.md)

The **KCO2 receive vault** borrows the recipient's existing UTXO, recreates its exact script and guard, and requires its balance to grow by at least a public minimum. A sender vault can pay a recipient vault by covenant ID and verify the actual increase. An owner can also pay an ordinary script or issue a claimable receipt under the sender's ID. The wallet signs an exact local debit. If a deposit wins a race with an outgoing payment, the wallet can rebuild that payment with the original proof. [Receive contract and transaction diagrams](docs/receive-vault.md) · [Offline wallet](docs/receive-wallet.md) · [Donor API](docs/donor.md)

The live KCO2 Vault redeem script is **7,073 bytes**, 487 bytes larger than the original. The measured transactions fit **33 ordinary top-ups**, **26 self-funded direct payments**, or **14 sponsored vault-to-vault credits** in an otherwise empty block, assuming independent vaults and the fixture amounts. [Transaction sizes and block mass](docs/receive-vault.md#what-fits-in-a-block)

The original **KCO1 payment vault** provides a compact benchmark. Each payment carries 2,112 bytes of cryptographic fields, including the successor guard. The verifier recovers the one-time public key from the signature and walks a sequential chain of guards. There is no Merkle path. The table compares this original profile with a packed Lamport implementation.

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
cargo run --locked --bin receive-vault -- --inbox-demo
cargo run --locked --bin receive-vault
cargo run --locked -- --lamport
cargo test --locked
```

Start with `--inbox-demo` for the wallet experience. It sends a conventional payment to a testnet-format deposit address, rotates the owner's key, then sweeps the pending payment into the new live vault using a separate sponsor. The default binary measures KCO1. The other two demos exercise direct KCO2 transfers and the packed Lamport comparison. Funding and sponsor keys in the demos are public fixtures. The build writes portable compiler artifacts and plain SilverScript under `build/`. A cached workspace can use `--offline --target-dir ../argent-lang/argent/target` as Cargo options.

## How a KCO1 payment works

1. **Prepare keys.** For each one-time key, derive 64 pseudorandom secret starts from its seed and hash each forward 15 times. Hash the 64 endpoints in order to get a 32-byte public key. Link each public key to its predecessor guard, starting from a zero tail. Fund exactly one authority UTXO at the resulting head.
2. **Choose a payment.** The signer encodes the actual spent outpoint, input value, successor guard, retained value, payment value and versioned payee script. It searches for a salt that makes the 64 hexadecimal digits of the transaction digest sum to 480. It reveals one intermediate value per chain.
3. **Verify and advance.** The contract reconstructs the same digest from the transaction. It checks the digit sum, finishes the 64 chains in exactly 480 hash steps, recovers the public key, and authenticates it against the current guard. Output 0 keeps the vault program and covenant lineage. Output 1 pays the signed destination.
4. **Renew.** An ordinary slot must install its committed predecessor. The final slot, identified by a commitment to the zero tail, can sign a fresh nonzero chain head. This supports repeated use without a tree or an ever-growing membership proof.

The signature itself is 2,080 bytes for the 64 chain values and salt. The remaining 32 bytes select the successor. [Assessment of potential savings from raw opcodes](docs/measurements.md#what-raw-opcodes-could-save)

## Where to look

| Question | Source |
| --- | --- |
| What address can I give an ordinary Kaspa wallet? | [Deposit and sweep guide](docs/deposit-inbox.md) · [Inbox contract](contracts/deposit_inbox.ag) · [Generated SilverScript](contracts/generated/deposit/Inbox.sil) |
| How does borrowing work for native KAS? | [KCO2 Argent vault](contracts/receive_vault.ag) · [generated SilverScript](contracts/generated/receive/Vault.sil) · [deposit, spend and replay rules](docs/receive-vault.md) |
| What does the original compact payment enforce? | [KCO1 Argent vault](contracts/chain_vault.ag) · [generated SilverScript](contracts/generated/Vault.sil) · [transaction profile](docs/spend.md) |
| How are secrets generated and signatures verified? | [Rust implementation](src/ots.rs) · [algorithm, test vector and literature](docs/cryptography.md) |
| How do I use my own disposable keys? | [Offline signer, reservation journal and transaction assembly](docs/wallet.md) |
| Why use hexadecimal digits? | [Seven-radix compiler comparison](docs/profiles.md) |
| How much does this save over Lamport? | [Measured comparison](docs/measurements.md) · [Lamport verifier](bench/lamport.ag) |

## Status

**Forging a new payment under one honest, single-use key reduces to breaking BLAKE3 in one of three ways.** A forger can be used to distinguish its keyed mode from random, find a collision, or find a predecessor of a chain value at a depth from 1 through 15. The reduction applies to quantum attackers with at most one classical chosen-payment query. Kaspa separately authenticates the vault's redeem script with BLAKE2b-256. The cryptography guide gives the proof, the single-key advantage bound and the assumptions needed to extend it to a wallet. [Reduction to BLAKE3](docs/cryptography.md#reduction-to-blake3)

The implementation is unaudited and the project claims no numerical post-quantum bit rating. Restoring an old signing file can disclose two different signatures under one key, outside the one-time guarantee.

Kaspa documents Toccata mainnet activation on June 30, 2026 at DAA score 474,165,565. All transactions reported here were executed locally. On December 2, 2026 the NSA urged US National Security Systems to accelerate migration to CNSA 2.0. That advisory supplies the migration context. This independent experiment has no CNSA approval. [Kaspa programmability](https://docs.kaspa.org/programmability) · [NSA announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
