# Kaspa Vault Lab

Run reproducible checks on a trusted local Kaspa OTS Chain checkout. The Lab executes the repository's Rust and Python programs with synthetic data. It requires no node, wallet file or funds. Use only a checkout you trust.

## Run locally

From the repository root, use Rust 1.94+ with rustfmt, Git, Python 3.9+ and the Python blake3 package. With uv, the first run is one command.

```sh
uv run --no-project --with blake3==1.0.10 python tools/vault_lab/run.py
```

With a Python virtual environment, install `blake3==1.0.10` and run `python3 tools/vault_lab/run.py`. The first run downloads build dependencies. Unless overridden, the Lab sets `CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_PROFILE_TEST_DEBUG=0` to save disk space. Cargo may rebuild artifacts previously compiled with debug info. Use `--offline` once Cargo has cached the vault and Argent dependencies. An external Python launcher such as uv has its own offline flag.

- `--repo PATH` selects another checkout with compatible demo commands and the updated profile reader.
- `--out PATH` selects a report directory. The default is `target/vault-lab` inside the checkout.
- `--baseline FILE` reports added or removed scenarios and profiles, per-input values, totals, block limits and compiler profile changes against a saved measurements JSON file.
- `--base-ref REF` compares the current measurements with the tables published at a local Git revision. This comparison does not execute the old revision. Table corrections can appear as changes even when runtime costs stayed constant.

To compare two revisions, save the first result before changing checkout.

```sh
python3 tools/vault_lab/run.py --out /tmp/vault-before
# Select the second checkout using --repo, or change revisions.
python3 tools/vault_lab/run.py --baseline /tmp/vault-before/measurements.json
```

## What is checked

1. Rust formatting, public KOC1 and KOC2 signature vectors reproduced by Python, and the complete locked Cargo suite including doctests. The Rust suite compiles the Argent contracts and compares the generated SilverScript for both vaults, Receipt and Inbox.
2. Twelve fixtures from the KOC1, Lamport and KOC2 demos and the ordinary payment and Inbox sweep test. Input bytes and VM units are summed across inputs. The JSON retains individual input measurements. For each fixture the Lab divides each mainnet block mass limit by the corresponding nonzero transaction mass and takes the smallest whole count. It cross-checks the capacities printed by the KOC2 and Inbox demos.
3. The compiler sweep in `tools/compare_profiles.py`. The Lab gets the Argent manifest from Cargo metadata and builds its locked CLI. The shipped profile must reproduce the KOC1 redeem script length.
4. The KOC1 and Lamport cost rows, the KOC1 block capacity paragraph, KOC2 capacity table, compact Inbox column, compiler profiles and selected README figures. The alternate Inbox experiment and other prose are outside these checks.

A failed command, unrecognized fixture or discrepancy in the current tables fails the run. Review changes in the underlying fixture, compiler and contract before editing published numbers. The tool never rewrites those numbers. Differences from a baseline alone are informational.

## Outputs and CI

Read `summary.md` for the Markdown report and `measurements.json` for machine-readable data. A run interrupted before measurement leaves an incomplete summary. The GitHub Actions workflow uses Rust 1.99.1 on Ubuntu and adds the report to the job summary. It runs on pull requests, pushes to the default branch and branch pushes on forks. Pull requests compare with the first parent of the test merge, so the base documentation matches the checkout.

Run the parser tests with `python3 -m unittest discover -s tools/vault_lab`. Keep parser fixtures in sync when changing Rust output labels. The Lab measures deterministic VM costs. It does not measure network throughput, validate live transactions or audit cryptographic security.
