# Deposit into a KOC2 Vault from Rust

For a payer that accepts an ordinary Kaspa address, use the recipient's stable deposit inbox. The API below is the single-transaction route for a covenant-aware wallet or sweeper that already knows the live vault. [Stable address and sweep SDK](deposit-inbox.md)

A donor can fund a Vault with ordinary KAS using the public covenant ID, current guard, vault salt and minimum deposit. Authenticate the recipient’s covenant ID on the intended network and load the trusted `contracts/receive_vault.ag` artifact as the builder’s primary app. Fetch the current unspent outpoint and its UTXO entry from a node. The SDK checks the entry’s covenant ID and complete locking script against the public descriptor, then adds the deposit to the entry’s actual balance.

The example spends one donor coin and returns its change. The caller supplies the donor’s signing callback, which Argent invokes once the inputs and outputs are in place. The recipient signs nothing. All amounts are in sompi.

```rust
use argent_runtime::{InputSigScript, TxBuilder, TxContext};
use kaspa_ots_chain::receive_target::ReceiveTarget;
use kaspa_consensus_core::mass::MassCalculator;
use kaspa_consensus_core::tx::{PopulatedTransaction, Transaction, TransactionOutpoint, UtxoEntry};
use std::error::Error;

fn assemble_deposit(
    builder: &TxBuilder<'_>,
    mass_calculator: &MassCalculator,
    target: ReceiveTarget,
    receiver: (TransactionOutpoint, &UtxoEntry),
    donor: (TransactionOutpoint, &UtxoEntry),
    donor_unlock: InputSigScript<'_>,
    deposit: u64,
    fee: u64,
) -> Result<Transaction, Box<dyn Error>> {
    let (donor_point, coin) = donor;
    let change = coin.amount.checked_sub(deposit)
        .and_then(|remaining| remaining.checked_sub(fee))
        .ok_or("donor coin cannot cover the deposit and fee")?;
    let mut context = TxContext::new().input(donor_point, coin.clone(), donor_unlock, 0);
    if change > 0 {
        context = context.output(coin.script_public_key.clone(), None, change);
    }
    let context = target.append(builder, context, receiver.0, receiver.1, deposit)?;
    let mut tx = builder.build(&context)?;
    let populated = PopulatedTransaction::new(&tx, vec![coin.clone(), receiver.1.clone()]);
    let masses = mass_calculator.calc_contextual_masses(&populated)
        .ok_or("invalid deposit transaction amounts")?;
    tx.set_storage_mass(masses.storage_mass);
    tx.finalize();
    Ok(tx)
}
```

The deposit may equal the configured minimum. The SDK appends the Vault input after the donor input and binds the successor to that actual input index. Any existing outputs retain their positions. Supply a mass calculator for the intended network. The example returns a finalized transaction with its witnesses, compute commitments and contextual storage-mass commitment. Before submitting, the sending wallet verifies the completed transaction and applies its network’s fee and relay policy. The `receive-vault` binary performs the offline mass and script checks.

A competing deposit changes the live outpoint and balance while preserving the descriptor. Fetch the successor and rebuild with the donor’s signing callback. An owner payment changes the guard, so obtain the current public state for that same authenticated covenant ID. Covenant discovery, node verification, donor funding and broadcast belong to the integrating wallet. [Wallet state and confirmation](receive-wallet.md)
