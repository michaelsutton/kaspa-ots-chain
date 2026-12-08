# Use the local research signer

`chain-wallet` generates a private chain, prints its public head, and signs the vault’s fixed two-output payment. All amounts are integer sompi. The signer works offline. The caller supplies and independently verifies the actual outpoint, value, payee script, fee and live guard.

## Wallet and signature compatibility

The KOC hash domains change the derived public keys, guards, signatures and vault redeem scripts. Create a fresh wallet and a new vault for this version. The journal starts with `KOCWLT01` for the payment vault or `KOCWLT02` for the receive vault. Signed JSON identifies its digest with `message_domain` set to `KOC1/msg` or `KOC2/msg`.

Use revision `eea0298` with the original journal and existing signed jobs for vaults created under the earlier hash domains. Its journal headers are `KSWLT001` and `KSWLT002`, and its jobs omit `message_domain`. The current signer rejects those journals before accessing reservations. The existing vault stays bound to its original redeem script even if its owner rotates the key. Preserve its one-use history when retrying an outstanding payment.

## Run a two-key chain

From the repo, these PowerShell commands use synthetic payment data. The sample payee is a v0 P2SH script with a placeholder script hash. It is suitable only for illustrating the encoding. Store wallet files in a private directory outside version control. Use new filenames for each run.

```powershell
$vault = cargo run --quiet --bin chain-wallet -- init demo.wallet 2 | ConvertFrom-Json
$fresh = cargo run --quiet --bin chain-wallet -- init future.wallet 3 $vault.vault_salt | ConvertFrom-Json
$fixtureTx = '01' * 32
$paymentSpk = '0000aa20' + ('11' * 32) + '87'
$first = cargo run --quiet --bin chain-wallet -- sign demo.wallet $vault.head $fixtureTx 0 20000000000 18950000000 1000000000 $paymentSpk | ConvertFrom-Json
$first.previous
cargo run --quiet --bin chain-wallet -- inspect demo.wallet $first.previous
```

The `head` and `vault_salt` from initialization are the guard and vault salt for the vault’s genesis state. A signature returns the public `spend` fields, `sig_salt` and `proof` as hex, and `previous` as the guard to install in output 0. To assemble and verify the first payment offline, save that public JSON and supply the input's covenant ID. This example uses a synthetic ID.

```powershell
$first | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 signed-payment.json
$fixtureCovenant = '44' * 32
$checked = cargo run --quiet --locked -- --assemble signed-payment.json $fixtureCovenant | ConvertFrom-Json
$checked | Select-Object txid,fee_sompi,script_units
```

The assembler emits the populated transaction as Rusty Kaspa consensus JSON and the assumed previous UTXO. It reconstructs that UTXO from the contract, guard, value and supplied covenant ID, then runs the signed spend in the VM. A real integration must first obtain the actual unspent output and validate these facts against it. The terminal output of the command is local data. No command here contacts a node. For an actual subsequent payment, use the confirmed successor's outpoint and value.

The final slot can rotate its authority to a separately created chain. Here the successor outpoint is also synthetic. The last argument must be the vault salt followed by the fresh chain head. A vault keeps its salt for life, so the fresh chain above was created with it.

```powershell
$successorTx = '02' * 32
$last = cargo run --quiet --bin chain-wallet -- sign demo.wallet $first.previous $successorTx 0 18950000000 17900000000 1000000000 $paymentSpk ($vault.vault_salt + $fresh.head) | ConvertFrom-Json
$last.previous -eq $fresh.head
```

The CLI accepts 1–4096 slots. Guard lookup selects a slot. The signer derives the ordinary successor guard from the original private file and checks the derived key against the current guard. Only the terminal slot accepts an externally supplied next head. Its original link committed to the all-zero sentinel, and the signature binds the replacement. The CLI rejects zero, all heads from its own file and a head that does not follow its own vault salt, which the vault could never open. The owner must check that the replacement is unused, accessible and exclusively assigned to this authority before releasing the rollover signature.

Check the intended transaction's storage mass, fee and payee script before reserving a key. The signer checks positive output amounts, available funds, supply bounds and the successor guard. The assembler can still reject an unspendable plan after a slot has been bound, and a node applies its own relay policy.

## Exactly one authorized transcript per key

Initialization obtains 32 random bytes from the OS, derives each slot seed with keyed BLAKE3 over a domain tag and the little-endian slot number, and writes the complete chain and one initialized reservation record per slot. It derives the public 16-byte vault salt from the same secret, unless a `VAULT_SALT` argument continues an existing vault. The file contains the master secret in plaintext. On Unix it is created with mode 0600, subject to the process umask. On Windows it inherits the destination directory ACL. Anyone with read access can derive all the keys.

Each signing process takes an exclusive OS file lock, validates the guard table and selected record, and records a keyed digest of the canonical spend transcript. The digest and a tag binding it to the slot occupy a preallocated record. The signer calls `sync_all()` before generating a signature, including when retrying a matching reservation. A repeated transcript produces the identical salt and proof. A different outpoint, economic field, successor or payee fails once the slot is bound. Invalid or torn records fail closed. A crash can leave the slot unusable. If the process exits after reserving but before returning the witness, retry the original arguments.

Fee bumps or payment edits cannot reuse a slot. Keep the exact transaction plan when preparing a signature. Rebroadcast that spend after a reorg when appropriate. A consumed UTXO does not erase previously disclosed signing material. The CLI has no “unreserve” operation.

The journal assumes a single trusted, local filesystem that honors file locks and durable writes. Writable copies, filesystem snapshots restored to older states, multiple signers initialized from the same secret, and malicious local processes can defeat one-time use. Encrypt and control access at the storage layer. Restoring an old backup of an active chain can reuse a key. If a signed transaction becomes permanently unusable, this profile has no skip or recovery branch. Use disposable wallets for offline research.

The library exposes seed-based primitives for test vectors and integration. Reconstructing a signing handle directly bypasses the CLI’s journal.

### Design note for recovery

Explore committing to a separately derived recovery secret at each KOC2 slot. Its preimage would permit one transition that preserves the full vault balance and advances to the precommitted next guard. An external input would pay the fee. A restored wallet could submit the same preimage again after a crash. A previously signed payment could still confirm first. Terminal rollover needs its own rule because the current terminal link has no precommitted successor. This is an open design item.
