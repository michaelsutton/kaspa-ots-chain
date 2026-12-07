# A KAS vault that anyone can top up

Alice can put her KAS in one UTXO, give Bob its public receive details and go offline. Bob spends that UTXO together with his own funds. Alice's covenant lets him replace it once, with the exact same script and at least her chosen minimum increase in KAS. When Alice pays someone, she authorizes an exact debit with one hash-based signature and changes her guard. Key consumption follows outgoing payments.

For an ordinary wallet, Alice shares the **deposit inbox address**. Bob sends a conventional payment. Alice can use that coin directly in an outgoing payment. A sweeper can also fold it into her latest Vault through the borrowed-receive entry. Independent payers can send to the address without racing for Alice’s current outpoint. [Stable deposit address](deposit-inbox.md)

```text
                        Alice's live Vault
                        100 KAS, guard G
                               |
             +-----------------+------------------+
             |                                    |
      Bob deposits 5 KAS                  Alice pays 20 KAS
      and covers the fee                  and allows 0.05 KAS extra
             |                                    |
      105 KAS, guard G                     79.95 KAS, guard G'
      same address and key                 payee gets 20 KAS
```

These are two alternatives starting at the same outpoint. If Bob's deposit confirms first, Alice's payment leaves **84.95 KAS** at G′. Its owner proof stays byte-for-byte identical.

## The receive rule

```argent
entry receive() emits next: Vault {
    byte[32] zero = byte[32](guard ^ guard);
    native_spend(zero);
    require(OpTxInputSeq(this.activeInputIndex) == (0 as byte[8]));
    require(min_receive > 0);
    require(next.value - self.value >= min_receive);
    become next <- self;
}
```

The emitted actor requires this input to authorize exactly one same-ID output. `become next <- self` requires its complete script public key to match the spent one. The program, guard and threshold therefore survive together. Other inputs can fund arbitrary additional outputs and fees subject to their own rules. The minimum is a **net** increase in sompi and includes equality. KCC-20 uses a strict increase above a threshold for its token amount. This profile applies the idea to native KAS and treats the configured value as the smallest acceptable deposit. [KCC-20 borrowed receive specification](https://github.com/kaspanet/kccs/blob/main/kcc-0020/borrowed-receive-authorization.md)

The public receive details are the authenticated covenant ID, current UTXO and the state needed to reconstruct its redeem script with the agreed compiler artifact. The 32-byte guard is a **hash commitment**. A donor can present the receive entry without learning the one-time public key, its predecessor opening or any secret chain value. A P2SH address alone does not provide the redeem script. Publishing or borrowing exposes the program and public state. Each successor outpoint and balance is visible. [Donor API](donor.md)

## The owner's three payment routes

Every pay has one positive continuing Vault. Its balance is determined by an exact local equation, checked on chain in sompi.

```text
old vault value + selected inbox inputs = new vault value + authorized payment + authorized allowance
```

| Route | Signed destination | Where the amount goes |
| --- | --- | --- |
| Direct | Complete versioned payee script public key | Ordinary unbound output immediately following this input's continuing Vault output. |
| Receipt | Complete versioned payee script public key | A second output authorized by this input, a Receipt under the sender's covenant ID. Anyone can settle its full value to the committed ordinary payee. |
| Credit | Distinct recipient covenant ID | Net increase of the adjacent recipient input's one continuing output. Its full script public key must match its input. |

For Credit, if the sender is input `i`, the recipient must be input `i + 1`. The sender checks that the increase from the recipient input to its authorized successor equals the signed payment. The recipient's own receive entry enforces its minimum. Each sender therefore pays for a distinct increase. A sponsor can cover fees, but adding to that increase would violate the sender's exact amount. Before reserving a key, the wallet checks the payment against the minimum supplied for the authenticated recipient Vault. A released credit below that fixed minimum cannot settle, and signing a replacement would reuse the key. [Credit signing and the Inbox alternative](receive-wallet.md)

```text
inputs                         outputs
ordinary fee sponsor           sender Vault, new guard, value - 10 KAS
sender Vault      [pay]        receiver Vault, same guard, value + 10 KAS
receiver Vault    [receive]    ordinary sponsor change, less fee
```

The allowance in this example is zero. The signer can instead permit an exact extra debit. In a composed transaction an assembler controls where that surplus goes. The actual fee is calculated over **all** inputs and outputs. In the fee-bump test, a sponsor reduces its own change and signs again. The actual fee rises from 0.5 to 1 KAS with the same vault witness, payee output and vault change. In another test, the receiver makes its own outgoing payment while an incoming credit is pending. The sender's original witness credits the receiver's new guard because the signed destination is its stable covenant ID. [VM regression tests](../src/bin/receive_vault/tests.rs)

A Receipt is a claimable intermediate UTXO. The owner signs the full versioned payout script. The Receipt stores its 32-byte BLAKE3 hash. To claim it, output zero must pay the Receipt's full value to an unbound script with that hash. Claim uses input zero, permits one ordinary fee-paying input and prohibits a same-ID successor.

If the payout script was chosen independently, substituting another at claim time requires a second preimage for that script. If a counterparty can choose both scripts before the owner approves one, the Receipt relies on BLAKE3 collision resistance. Direct pays the exact signed script bytes in the original transaction. [Receipt issuance and claim](../contracts/receive_vault.ag)

## What Alice signs

```text
"KOC2/pay" || sender ID || current guard || successor guard
           || minimum LE8 || payment LE8 || allowance LE8
           || mode U8 || destination

digest = BLAKE3("KOC2/msg" || salt32 || above)
```

Each ID and guard is 32 bytes. Modes Direct, Receipt and Credit use bytes 0, 1 and 2. Direct and Receipt sign the two-byte big-endian script version followed by the complete script bytes. Credit signs exactly the 32-byte ID. The signer grinds a salt until the 64 hexadecimal digits sum to 480. The same fixed-sum verifier and ordinary BLAKE3 chain links serve both protocol versions. The wallet uses a separate KOC2 seed derivation and message domain. [Cryptographic construction](cryptography.md) · [Signer and journal](receive-wallet.md)

The current outpoint, observed balance and sponsor are deliberately absent. A deposit can change the first two, and a wallet can replace the sponsor. Reassembly needs the latest unspent successor and fresh ordinary input signatures where applicable. The signed permission lasts while this guard remains current. Replacing a pending payment with a different destination, amount or allowance would expose a second proof under one key. An unconfirmed or rejected payment still counts as a disclosed proof. The transcript binds the genesis-derived ID, with no separate network field. A network fork that shares the same live vault state can accept the same payment.

Under an honestly generated guard, accepting a fresh payment intent after at most one authorized intent gives a reduction to BLAKE3 chain inversion, collision finding or distinguishing its keyed mode from random. The same argument covers an attacker with quantum computation and classical access to the signer. Borrowed receives use no owner signature and disclose no additional chain words. [Security reduction and assumptions](cryptography.md#reduction-to-blake3)

## Why the vault can recognize itself after a deposit

The verification begins at a single authenticated genesis Vault. The importer recomputes the KIP-20 ID and checks that the sole bound funding output has the expected program, guard and threshold. A different genesis can copy a public state under a different ID. Recipients and signers must pin the actual ID and verify the funding and current UTXO against their network. [Genesis verifier](../src/advanced_genesis.rs)

From that genesis, Receive produces one Vault. Pay produces one Vault and optionally a Receipt. Claim produces zero continuing outputs under the Receipt's ID. Inductively, the lineage has one live signing authority even while several Receipts are outstanding. This is what makes it possible to sign the ID and guard in place of an outpoint. An arbitrary second same-ID program would invalidate this argument because it could create another authority. Only the typed Receipt is permitted as the second same-ID output.

Each pay leaves a positive balance in the continuing Vault. At terminal rollover, install the head of a newly initialized, durably stored wallet. The signer rejects every guard in its current wallet file. It has no record of guards in earlier files. Reinstalling a historically used guard under the same KOC2 covenant ID makes its previously published payment authorization valid again wherever the balance and route still permit it. The old witness works because it signs the ID and guard and omits the outpoint. [Wallet rollover and recovery](receive-wallet.md)

The receive threshold stays fixed and puts a real KAS cost on outpoint churn. Multiple donors can still race for one receiver and must rediscover its successor if they lose. A common recipient serializes these spends even when many independent vaults can transact in parallel.

### Vaults from the earlier prototype

Revision `eea0298` used different BLAKE3 domain tags. A funded vault from that revision commits to its original redeem script. Use that revision and its up-to-date signing journal for outgoing payments, and its sweeper for deposits pending at its Inbox. A fresh vault gets its own signing journal, covenant ID and deposit address. [Signing journal and recovery](wallet.md)

Revision `1ceab42` uses the current signing transcript and the earlier sweep-only Inbox. A vault funded with those scripts still needs that revision for spends and sweeps. Direct Inbox funding requires the new Vault and Inbox scripts from genesis.

## What fits in a block

For the demo's 1 KAS receive minimum, the compiled Vault is **7,157 bytes**, up **84 bytes** from the sweep-only KOC2 Vault. Its separate Receipt is 135 bytes and the Inbox is 167 bytes. These are instantiated scripts. The receive branch skips the 480 signature-chain hashes, but every P2SH spend still carries the Vault's entire redeem script. A bilateral credit carries one copy for each vault.

| Measured transaction | Estimated tx bytes | Compute mass | Transient mass | Storage mass | Txs/block |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ordinary donor tops up Vault | 7,520 | 8,990 | 30,080 | 0 | 33 |
| Vault pays ordinary SPK, self-paid fee | 9,614 | 12,144 | 38,456 | 1,011 | 26 |
| Vault pays ordinary SPK with two Inbox deposits, self-paid fee | 10,071 | 12,601 | 40,284 | 2,272 | 24 |
| Sponsored sweep of one Inbox deposit into Vault | 7,800 | 9,630 | 31,200 | 0 | 32 |
| Vault pays ordinary SPK, separate sponsor and sponsor change | 9,782 | 13,672 | 39,128 | 1,836 | 25 |
| Vault credits another Vault, separate sponsor | 17,032 | 21,032 | 68,128 | 830 | 14 |
| Two vaults batch a Receipt and a Direct payment, separate sponsor | 19,436 | 25,866 | 77,744 | 5,862 | 12 |
| Receipt delivers its full value, separate sponsor | 514 | 2,234 | 2,056 | 0 | 223 |

The first row takes 14,749 VM units on the receiving Vault and 100,001 on the ordinary donor input. The two-deposit payment takes 680 and 683 on the Inbox inputs and 183,121 on the paying Vault. The bilateral credit takes 183,693 on the paying Vault, 14,758 on the receiving Vault and 100,001 on the sponsor. Changing fixture states and amounts can change script sizes, executed units and storage mass. All rows use native v1 transactions. [Inbox VM fixtures](../tests/deposit_inbox.rs)

Capacity is the smallest integer quotient across the pinned network's compute, transient and storage limits (500,000, 1,000,000 and 500,000 respectively). A zero-mass dimension places no limit on that row. Coinbase contributes zero to these dimensions. The figures assume a block otherwise empty of ordinary transactions and independent live input sets. At 10 blocks/s the mass-only capacities for direct self-paid payments and sponsored bilateral credits correspond to 260 and 140 transactions/s respectively. Payments contending for one recipient's outpoint do not have that parallelism. [Reproduce the mass calculation](../src/bin/receive-vault.rs)

## Verification

```sh
cargo run --locked --bin receive-vault
cargo test --locked --all-targets
```

The harness builds synthetic funding transactions, runs each input including ordinary signatures in Rusty Kaspa's budgeted VM, and calculates transaction masses using the pinned mainnet parameters. Tests exercise changed payment terms, incorrect receiver ID, donated value below the minimum, altered guard and threshold, split successors, receipt diversion, and reuse after key rotation. The wallet integration tests assemble real witnesses at different observed outpoints and balances. These are offline measurements. The signature construction and covenant have not received an independent cryptographic or protocol audit. [Argent contract](../contracts/receive_vault.ag) · [Shared OTS verifier](../contracts/ots.ag) · [VM harness](../src/bin/receive-vault.rs)
