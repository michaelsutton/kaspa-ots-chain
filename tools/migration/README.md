# Offline migration simulator

Estimate the block space for moving ordinary fixture outputs into fresh KOC2 vaults. This is a research model. It cannot transfer funds, accept a wallet, inspect a balance or predict inclusion on a live network. Never send funds to the public fixtures.

Run from the repository root with Rust and Python 3.9+. Only the Python standard library is needed. Add `--offline` if Cargo already has the locked dependencies.

```sh
python3 tools/migration/simulate.py
python3 tools/migration/simulate.py --wallets 1000000 --shares 10 25 --waves 24 --interval 3600 --fee-multiplier 2 --json
python3 -m unittest discover -s tools/migration
cargo test --locked --bin receive-vault migration_checks
```

## Where the estimates apply

The built-in results apply only to the **200 KAS vault output** and the fixed funding shape below. The wallet count is a hypothetical population of identical launches. Storage mass varies with the amounts. With one ordinary input, the same 0.5 KAS fixture fee and the pinned parameters, the limiting dimension changes from compute at 200 KAS to storage at 18 KAS. For a 1 KAS output the mass limits admit only 14 launches per otherwise empty block. The Rust test also measures 10 KAS. Rebuild and remeasure the transaction before modeling other amounts.

The fee estimate uses compute and transient mass only. It cannot establish the relay minimum on a live node, particularly when storage dominates. The VM tests do not check mempool standardness or acceptance of any profile, including the 16-input transaction.

[The reference measurements](launch.json) are shared by the Python tests and a Rust test that rebuilds and compares all three profiles. Review any change in the pinned parameters, transaction shape or VM before updating this file.

## Assumptions

- One wallet funds one new KOC2 vault in a single transaction. Each row represents an entire population with the same input count. Rows are alternatives. The model does not mix them or sum their capacities.
- The Rust demo uses 1, 4 or 16 equal ordinary Schnorr inputs totaling 200.5 KAS, one 200 KAS vault output, no ordinary change and a 1 KAS receive minimum. It runs each input in the budgeted VM and checks the genesis output with the repository verifier. It never simulates one million real signatures. Each hypothetical launch needs independent inputs and a distinct vault.
- The launch still spends ordinary inputs. This estimates a migration while those signatures remain usable. It does not rescue compromised funds, model a race against theft or benchmark signatures used for subsequent vault payments.
- Each block allocates the specified percentage of each mass dimension. Capacity is the smallest whole quotient across nonzero costs. An unused budget cannot be carried to another block. A transaction that cannot fit this allocation has no finish time. Block rate and limits come from the pinned consensus parameters.
- Wallets arrive in equal waves starting at time zero. Earlier waves receive any remainder one wallet at a time. Peak queue is measured immediately after arrival. Finish time includes idle gaps and the last partial block, rounded up to whole seconds. There is no finality delay, propagation, mempool competition, reorganization, transaction rejection or node policy simulation.
- The fee scenario uses the same non-contextual relay floor estimate as the existing demo, times a positive integer multiplier. It is an aggregate for the requested population, even if the chosen budget cannot fit a transaction. Fees are modeled independently of the 0.5 KAS paid by the fixed fixture. Changing this assumption does not rebuild the outputs. The estimate is not a fee quote.

## Compare other scenarios

Save the measurement input separately from the result. A saved file allows repeats without Rust or a network. Keep the Git revision with each saved measurement.

```sh
mkdir -p target
cargo run --locked --quiet --bin receive-vault -- --migration-demo > target/launch.json
python3 tools/migration/simulate.py --fixtures target/launch.json --shares 10 50 --json
```

Use a separate input file for another measured transaction format, keep limits and population assumptions comparable, and set a distinct `scenario` name. Each file must use 100,000,000 sompi per KAS, a positive integer block rate and one profile per input count. If supplied, `script_units` must hold one nonnegative integer for each input. Use a separate file for each variant with the same input count. The loader checks the structure and treats custom mass and fee values as assumptions. It cannot verify how they were measured. Only the KOC2 launch fixtures are implemented in Rust here.
