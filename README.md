# Kaspa OTS Chain — 26 post-quantum vault payments per block

**Kaspa One-Time Signature Chain** (KOC) authorizes native KAS payments with a 2,080-byte hash-based signature. The receive vault’s **7,073-byte redeem script** verifies the signature and keeps the change under the next signing key. In the benchmark, a self-funded payment to an ordinary Kaspa address takes an estimated 9,530 bytes. The block count assumes the measured amounts, independent vaults and an otherwise empty block. [Receive-vault measurements](docs/receive-vault.md#what-fits-in-a-block)

> [!WARNING]
> **Research prototype. Do not use with real funds.** This repository explores post-quantum signatures and vault design using Kaspa covenants. The `chain-wallet` CLI is only a tool for exercising the contracts offline. It lacks essential wallet safeguards, and a signing mistake can permanently strand funds.

**We especially welcome critical review** of the [cryptographic argument and its assumptions](docs/cryptography.md#reduction-to-blake3), the [Argent covenants](contracts) and the [generated Silverscript](contracts/generated). The scripts and their compiled behavior still need independent audit. Given the experimental nature of this work, please feel free to [open a public GitHub issue](https://github.com/michaelsutton/kaspa-ots-chain/issues/new) with questions, critiques or security findings.

For one honestly generated key used to sign at most one payment, forging a different payment with a quantum computer would yield an attack on BLAKE3’s keyed mode, collision resistance, or one-wayness on iterated hash chains. All measurements come from local execution in Rusty Kaspa’s VM.

## How a one-time key becomes a reusable vault

The verifier is written in Argent, compiled to Silverscript and uses ordinary BLAKE3. A signing key starts with 64 secret values. Hash each value forward 15 times, then hash the 64 endpoints together to get one 32-byte public key. To sign, the owner varies a salt until the payment digest has 64 hexadecimal digits that sum to 480. Each digit selects how far along its chain to reveal a value.

The verifier checks the sum and hashes the revealed values forward to recover the endpoints. Why fix the sum? Once you have seen a signature, you can advance any revealed value by hashing it. But if you increase one digit of a valid digest, **another digit must decrease** to keep the total at 480. That is the step a forger cannot take just by hashing forward.

Those 64 short chains sign **one** payment. A second chain links **successive keys**. The vault stores a 32-byte guard committing to the current public key and the next guard. A spend opens one link and installs the next guard. The witness carries one link regardless of how many keys the owner prepared. No Merkle path is needed. [Signing algorithm, guard and test vector](docs/cryptography.md)

## What fits in a Kaspa transaction

**KOC1** is the original payment vault. It signs a particular outpoint, payee and change. For the same payment, its complete input script is **75.7% smaller** than the packed Lamport benchmark included in this repository. Both sizes include the compiled verifier. [Lamport contract](bench/lamport.ag) · [Rust benchmark](bench/lamport.rs)

| Measured in Rusty Kaspa’s VM | KOC1 payment | Packed Lamport payment |
| --- | ---: | ---: |
| Cryptographic witness including the next guard | 2,112 B | 16,416 B |
| Complete input script | 8,718 B | 35,842 B |
| Executed VM units | 178,770 | 1,804,550 |

The 2,080-byte signature consists of 64 chain values and a 32-byte salt. The next guard adds 32 bytes. The complete-input measurements include the actual Argent-compiled scripts. The Lamport baseline sends only the opposite public hash for each secret it reveals. [Reproduce the comparison](docs/measurements.md) · [Why base 16](docs/profiles.md)

## Receiving without using a signing key

**KOC2** is the receive vault. It uses the same signature as KOC1 and signs a payment intent tied to the vault’s covenant ID and current guard. Someone can deposit by spending the live vault UTXO and recreating it with the same locking script and a higher balance. The owner keeps the current signing key. If a deposit confirms before an outgoing payment, the owner can still use the same signed intent at the new outpoint. [Receive contract and transaction diagrams](docs/receive-vault.md)

An ordinary wallet can also pay a reusable Kaspa address. The payment waits in the Inbox until a sponsor sweeps its full value into the live vault. The address stays valid across owner key rotations.

```text
Ordinary wallet       -> reusable Inbox address -> sponsored sweep -> live vault
Covenant-aware wallet -> deposit directly into the live vault
```

In an otherwise empty block, the measured KOC2 transactions fit **26 self-funded outgoing payments**, **32 sponsored Inbox sweeps**, or **14 sponsored vault-to-vault credits**. Each figure assumes the example amounts and independent vault inputs. [Block mass and payment capacity](docs/receive-vault.md#what-fits-in-a-block) · [Inbox measurements and wallet workflow](docs/deposit-inbox.md)

## Run it

Use Rust 1.94 or newer. Run the following commands from the repository root. Cargo fetches the pinned Argent compiler and runtime on the first build. [Argent revision](https://github.com/argent-lang/argent/commit/a7675a3203608b3c0220f287f82ce49503399fa9)

```sh
cargo run --locked                                      # Sign and verify a KOC1 payment
cargo run --locked -- --lamport                         # Measure the same payment with Lamport
cargo run --locked --bin receive-vault                  # Exercise KOC2 spends and receives
cargo run --locked --bin receive-vault -- --inbox-demo  # Pay an address, rotate the key, sweep
cargo test --locked
```

The demos use public fixture keys. The compiler writes artifacts and generated Silverscript under `build/`. Once Cargo has cached the dependencies, you can run the same commands with `--offline`.

[Kaspa Vault Lab](tools/vault_lab/README.md) runs the tests, reproduces the signature vectors and checks the published measurement tables against the compiled fixtures. The report lists each transaction's script cost, size and mass.

## Read the implementation

| Question | Source |
| --- | --- |
| What does the signature verifier actually check? | [Argent verifier](contracts/ots.ag) · [Rust signer](src/ots.rs) · [Public keys and full test signatures](tests/vectors/signatures.json) · [Cryptography and literature](docs/cryptography.md) |
| What exactly does a payment authorize? | [KOC1 signed bytes](docs/spend.md) · [KOC1 contract](contracts/chain_vault.ag) · [KOC2 contract](contracts/receive_vault.ag) |
| What keeps the wallet from signing twice? | [One-time key journal and recovery limits](docs/wallet.md) · [Signing across a borrowed receive](docs/receive-wallet.md) |
| How can a wallet send KAS to the vault? | [Ordinary deposit address](docs/deposit-inbox.md) · [Inbox contract](contracts/deposit_inbox.ag) · [Direct deposit API](docs/donor.md) |
| What does the compiler emit? | [KOC1 Silverscript](contracts/generated/Vault.sil) · [KOC2 Silverscript](contracts/generated/receive/Vault.sil) · [Inbox Silverscript](contracts/generated/deposit/Inbox.sil) · [Potential savings from raw opcodes](docs/measurements.md#what-raw-opcodes-could-save) |
