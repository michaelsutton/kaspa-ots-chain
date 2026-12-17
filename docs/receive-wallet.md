# Signing through a borrowed receive

A borrowed receive replaces the outpoint while preserving the vault’s guard and increasing its balance. The funding sender learns the guard already present in the covenant state. The sender does not need the owner’s seed, public-key preimage, salt or one-time signature.

## An offline payment in PowerShell

Use a new private file for each wallet. `init-v2` creates a KOC2 guard chain. KOC1 and KOC2 have distinct wallet headers and slot-key derivation domains. A signed receive-vault job carries `profile: "KOC2"` and `message_domain: "KOC2/msg"`. Earlier releases wrote jobs without that domain field, including some already labeled `KOC2`. Use revision `eea0298` to assemble those jobs with their original scripts. [Wallet and signature compatibility](wallet.md#wallet-and-signature-compatibility)

```powershell
$sender = cargo run --quiet --bin chain-wallet -- init-v2 sender.wallet 2 | ConvertFrom-Json
$receiver = cargo run --quiet --bin chain-wallet -- init-v2 receiver.wallet 2 | ConvertFrom-Json
$senderId = '77' * 32
$receiverId = 'aa' * 32
$receiverMinimum = 100000000
$senderOutpointTx = '11' * 32
$receiverOutpointTx = '22' * 32
cargo run --quiet --bin chain-wallet -- sign-v2 sender.wallet $sender.head $senderId 100000000 20000000000 1000000000 50000000 credit $receiverId --receiver-min $receiverMinimum | Set-Content -Encoding utf8 credit.json
cargo run --quiet --bin receive-vault -- --assemble credit.json $senderOutpointTx 2 20000000000 $receiverOutpointTx 3 30000000000 $receiver.head $receiverMinimum
cargo run --quiet --bin chain-wallet -- inspect receiver.wallet
```

All IDs, balances and outpoints above are fixtures. `$senderId` and `$receiverId` stand for the distinct covenant IDs established at genesis. The printed `head` is the public guard for the new vault. Record the authenticated funding transaction and covenant ID. Anyone can create a different covenant with a copied public guard. The CLI takes the expected ID from the caller and binds the selected slot to it on signing a payment. Only the sender’s owner slot becomes bound in this example. The sender retains 18,950,000,000 sompi, the existing receiver balance grows from 30,000,000,000 to 31,000,000,000 sompi and the transaction pays 50,000,000 sompi as its fee.

The command takes these arguments, with all amounts in sompi.

```text
chain-wallet sign-v2 FILE CURRENT_GUARD COVENANT_ID MIN_RECEIVE LIVE_BALANCE PAYMENT ALLOWANCE direct|receipt TARGET_SPK [ROLLOVER_HEAD]
chain-wallet sign-v2 FILE CURRENT_GUARD COVENANT_ID MIN_RECEIVE LIVE_BALANCE PAYMENT ALLOWANCE credit RECEIVER_ID [ROLLOVER_HEAD] --receiver-min SOMPI
```

| Mode | Target | Payment |
| --- | --- | --- |
| `direct` | Hex of the complete versioned script public key | Pays the chosen script in an ordinary output. |
| `receipt` | Hex of the complete versioned script public key | Creates a typed Receipt under the sender’s covenant ID, payable to the chosen script. |
| `credit` | 32-byte recipient covenant ID in hex | Increases an existing distinct vault’s balance. Its key and policy survive the receive. |

The signer sets the recipient amount and the exact local allowance. Vault change equals its current value minus those two numbers. In a composed transaction the assembler may allocate that allowance to fees or other outputs. The owner authorizes this full amount to leave the vault. Other inputs can fund additional fees.

For a fresh `credit`, read `--receiver-min` from the authenticated recipient Vault on the intended network. Verify the recipient’s covenant ID and its funding or live Vault script against the claimed receive policy. The policy stays fixed across deposits and owner key rotations. The offline signer relies on this caller-supplied amount. Before reserving a slot it checks that the recipient minimum is positive and the payment meets it. The positional `MIN_RECEIVE` is the sender’s own receive policy. [Verifying a recipient Vault](donor.md)

A sponsor can pay fees on a signed Credit. Increasing the recipient’s balance above the exact authorized payment would change the signed terms, so a sponsor cannot rescue an already signed below-minimum Credit to this vault. For a smaller amount, choose `direct` **before signing** and pay the recipient’s Inbox address. A sponsor can then supplement the separate Inbox sweep to meet the minimum. [Inbox sweep and sponsor supplement](deposit-inbox.md)

For `direct` and `receipt`, the assembler takes the signed file followed by the sender’s current transaction ID, output index and balance. For `credit`, append the recipient’s current transaction ID, output index, balance, public guard and receive threshold, as shown above. The extra signing flag affects only the preflight check. Existing signed KOC2 jobs still assemble as before. A previously reserved credit can also reproduce its identical witness with the earlier command line.

Only the terminal slot accepts a replacement head. Initialize a distinct fresh KOC2 wallet first, protect that file, then provide its public head in the `ROLLOVER_HEAD` position. The signer checks only its current file. A guard reused from an older file can reactivate a payment already signed under this covenant ID. `inspect FILE [GUARD]` reports the local slot and its reservation status.

## What survives an incoming deposit

The owner signs a payment intent for the live guard. Outpoint and balance can change when deposits arrive, so the transaction builder reads them again when preparing the actual spend. A confirmed borrow can obsolete a transaction you already assembled. Reassemble the **same recorded intent and witness** against the new live input. Verify the covenant identity, guard and receive policy on the successor before doing so. Any additional deposit stays in the continuation under the signed debit rules.

The wallet preflights the supplied sender balance and rejects a debit that leaves zero or negative change. The observed balance stays out of the signed transcript and JSON. Reading the same file after a borrow and requesting the same authorization produces the same signature. The journal also binds the sender’s covenant ID, guard, successor guard, threshold, mode, destination, payment and allowance. Reusing a slot with any different signed terms fails before a new witness can leave the process.

Treat publication of a payment witness as irreversible authorization, including when a borrow confirms first. A different destination or debit needs a fresh key after the authorized payment advances the guard. A provisional or absent confirmation does not make another signature safe. One key epoch must have a single live authority. Never initialize independent vaults with a reused guard or restore a pre-signing wallet snapshot.

The wallet is an offline fixture signer. Operators must discover and validate real UTXOs independently. The journal assumes one trusted local file, a filesystem that honors OS locks and durable writes, and no rollback or cloning. [Wallet storage and failure behavior](wallet.md)

## Retrying an interrupted KOC2 payment

The journal stores a digest of the payment terms. Keep the original plan separately, including the replacement head for a terminal payment. `inspect FILE CURRENT_GUARD` reports the local reservation for that guard. Omitting the guard selects the initial head. A bound slot alone cannot tell you whether the signer returned a signature or whether the payment confirmed.

| What happened in the offline demo | What the current signer supports |
| --- | --- |
| The reservation was saved, but signing stopped before producing a witness. | Reopen the original, up-to-date journal and retry the same terms. The slot stays bound even if no signature reached the caller. |
| The signed JSON was lost during rollover. | With the original plan and both wallet files intact, read the same replacement head from the new wallet. Repeat the original authorization with the old wallet. Choosing a different replacement head changes the signed terms. |
| A deposit arrived while the payment was pending. | If the covenant ID, guard and policy still match, the higher observed balance can be supplied on retry. Assemble against the updated outpoint and amount. |
| The guard advanced, the journal is damaged or stale, or the original terms are unknown. | Stop. The CLI cannot determine the live state or reconstruct a missing plan from its digest. Never roll back the journal or clear a reservation. |

These retries reproduce a single authorization. The [proposed recovery transition](wallet.md#design-note-for-recovery) would advance past a slot without completing its payment. The current contracts have no such operation.

## Recovery research

Run the current offline wallet tests and the separate proposal model with

```sh
cargo test --locked --bin chain-wallet --test receive_wallet --test wallet_journal
cargo test --locked --test recovery_model
```

[The model](../tests/recovery_model.rs) assumes an authenticated, nonterminal successor and a verified recovery authorization for one vault and guard. It changes only the guard. All deposits stay in the vault, and an external input covers a positive fixture fee. The examples use abstract units. The model contains no secret derivation, witness verification, chain tracking or contract changes.

A signed payment can win the race with a recovery. Either outcome can be reversed by a reorganization. Both paths can reach the same successor guard with different balances. In the model, a previously authorized follow-up payment can still execute on the replacement branch if the remaining balance covers it. Observing the successor guard alone cannot establish which earlier payment was included. Retrying recovery cannot cancel a disclosed payment. The model requires the original vault ID, guard and receive minimum to match. The model stops at the last slot because the current terminal link has no committed next head.

Even after a hypothetical recovery, a stale backup alone cannot establish that the next key is unused. Resuming signing would require authenticated live state, exclusive control and independent evidence of prior reservations. How to establish those guarantees and how to commit a terminal successor remain open questions. Neither the tests nor the model make restored backups safe for signing.
