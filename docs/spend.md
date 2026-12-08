# The KOC1 payment

One authorized payment consumes one native v1 Kaspa covenant input. Output 0 is the continuation of the same vault and covenant ID with an agreed successor guard. Output 1 pays a script chosen by the signer. Both amounts are in sompi. Their difference from the input value sets the fee. Transaction lock time, input sequence, gas and payload length are zero, and the 20-byte subnetwork ID is native (all zero).

## Signed bytes

The message challenge is `BLAKE3("KOC1/msg" || sig_salt || T)`. The 32-byte `sig_salt` is part of the signature. The contract builds `T` from introspection and its checked successor state. The wallet constructs the following byte sequence with no markers between fields.

| Offset | Length | Field |
| ---: | ---: | --- |
| 0 | 32 | Input's previous transaction ID, in Kaspa hash byte order |
| 32 | 8 | Previous output index, zero-extended from u32 and encoded little-endian |
| 40 | 8 | Spent UTXO value, little-endian |
| 48 | 32 | Successor guard, called `previous` in the entry ABI |
| 80 | 8 | Output 0 value, little-endian |
| 88 | 8 | Output 1 value, little-endian |
| 96 | remainder | Entire output 1 script public key, two-byte big-endian version followed by script bytes |

The payee script occupies the final field, so it needs no length delimiter. Kaspa monetary bounds keep the positive eight-byte script numbers identical to unsigned little-endian amounts. The digest uses the full output script and the total input amount. Changing the payee, fee split, retained value or outpoint changes what the signer authorizes.

## What the node and vault supply

The UTXO referenced by the signed outpoint determines the actual current guard, input script, covenant ID and amount. Argent emits a check that this input authorizes exactly one continuing output. The vault checks its index is zero and its input covenant ID is nonzero. Argent's generated `validateOutputState` requires that output's script to commit to the same program and the signed successor guard. The recipient must yield the zero sentinel from covenant-ID introspection. Consensus validates the ID of any new genesis binding. The demo funds the initial vault as the only output in its genesis group. [Generated contract](../contracts/generated/Vault.sil) · [KIP-20 covenant IDs](https://github.com/kaspanet/kips/blob/master/kip-0020.md)

Input witness bytes, v1 compute budget and storage mass are outside the signature transcript. The witness contains the signature itself. Execution budgets must cover measured resource use, and contextual mass rules still apply. These fields do not grant discretion over outputs or the fee. This is a dedicated payment authorization profile. It supports neither arbitrary input sets nor native sighash modes. A fork replay across networks with literally identical UTXO history and state is outside the domain separation of v1. [Rusty Kaspa v1 hashing](https://github.com/kaspanet/rusty-kaspa/blob/68cf8a51ff7c39a82b85d85c85eb818a51c2b6d1/consensus/core/src/hashing/tx.rs)

## Sequential authority and renewal

For a key with public commitment `P` and predecessor `C`, the stored guard is `BLAKE3("KOC1/link" || vault_salt || C || P)`, where `vault_salt` is the 16-byte vault salt in the vault state. Verification reconstructs `P` from the signature. An ordinary spend supplies `C`, signs it, and installs it in output 0. The funding commitment thus preselects the next key. Every ordinary spend carries one 32-byte link, independently of the number of keys prepared. The reverse order comes from the KCC20 borrowed-receive design. [KCC20 reference Argent contract](https://github.com/argent-lang/kcc20-reference/blob/27f8403fee55863125b044c73b2c9449d997a6ca/contracts/kcc20.ag)

A terminal key is committed as `BLAKE3("KOC1/link" || vault_salt || zero32 || P)`. When this matches the current guard, the signature may install a new nonzero head chosen at signing time. The wallet requires an explicit replacement on this slot. The holder must control that replacement chain and must have built it with the same `vault_salt`. Funding the same guard twice or rotating separate authorities onto the same keys breaks the single-use assumption.

One confirmed spend per UTXO does not imply one signed digest per key. A signer must serialize releases before either competing transaction reaches the mempool. The journal permits identical retries. Without a skip branch, losing the exact authorized spend, or losing the ability to confirm it after signing, can strand the vault. [Wallet operation and recovery limits](wallet.md)
