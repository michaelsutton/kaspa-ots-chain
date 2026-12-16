# Choosing the radix on Kaspa

Base 16 had the smallest combined script and cryptographic witness in a sweep of seven generated radices. The shipped Argent contract specializes base 16 further, bringing the combined footprint to **8,705 bytes**. Base 256 cuts the witness words in half relative to base 16, but each digit can require 255 hash steps. Silverscript's statically unrolled verification code makes those long chains expensive even before executing a spend.

## Reproduce

From the repository root, [Vault Lab](../tools/vault_lab/README.md) builds the compiler selected by Cargo and checks the table below. To run just the sweep with an existing compiler, use Python 3.9+.

```sh
python3 tools/compare_profiles.py --argentc /path/to/argentc
```

These measurements used the local Argent checkout at `a7675a3203608b3c0220f287f82ce49503399fa9`, which pins `silverscript-lang` 1.0.2 in its lockfile.

Use `--argentc /path/to/argentc` to select a different compiler. The script creates temporary Argent sources, calls `argentc build` on each, reads the resulting contract templates and removes its working directory. It compiles the checked-in contract as the first row, then substitutes generated high-level recovery functions into the same payment and continuation policy. All candidates consume the full 256-bit digest. For widths that do not divide 256, the final shorter digit uses its own shorter chain. Reusing the same application tags here makes compiler comparisons consistent. A fork adopting different wire parameters would need its own protocol identifier and signer.

The compiler's Vault template supplies a byte prefix and suffix. A 32-byte guard adds 33 serialized state bytes between them. The combined column adds that complete redeem script to the salt, proof words and predecessor. Transaction headers, witness pushes, entry selector, output scripts and other transaction fields have their own costs. Measured runtime, transaction mass and fee policy for the shipped implementation belong with its VM demo. The alternate rows are static compiler measurements and analytic hash counts. They have no independent VM validation or reviewed signer.

## Compiler sweep

| Source | Radix | Sum | Redeem B | Salt + words + link B | Combined B | Verify chain hashes | Mean salt trials |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Shipped** | **16** | **480** | **6,593** | **2,112** | **8,705** | **480** | **92.66** |
| Generated | 4 | 192 | 10,448 | 4,160 | 14,608 | 192 | 31.75 |
| Generated | 8 | 298 | 8,891 | 2,816 | 11,707 | 298 | 53.06 |
| Generated | 16 | 480 | 7,408 | 2,112 | 9,520 | 480 | 92.66 |
| Generated | 16 | 512 | 7,408 | 2,112 | 9,520 | 448 | 134.60 |
| Generated | 32 | 791 | 8,369 | 1,728 | 10,097 | 791 | 165.77 |
| Generated | 64 | 1,330 | 9,393 | 1,440 | 10,833 | 1,331 | 301.39 |
| Generated | 128 | 2,293 | 12,135 | 1,248 | 13,383 | 2,294 | 558.16 |
| Generated | 256 | 4,080 | 16,752 | 1,088 | 17,840 | 4,080 | 1,052.83 |

Each endpoint takes a branch for each set bit of its remaining step count. A generated branch contains ordinary high-level BLAKE3 expressions, at most four per expression. Generated variants share this lowering style. Source reshaping, compiler revisions and covenant policy edits can change static sizes. This sweep identifies a measured choice within that family and leaves global optimality open.

The generated probe adds each digit to the checksum and each endpoint to the growing buffer. The shipped contract checks the sum up front with seven-byte arithmetic, recovers endpoints in groups of sixteen, and appends each group to the commitment input. Both cover the same ordered 64 lanes. These source changes save 815 redeem-script bytes against the generated base-16/480 profile while preserving the signature wire format.

A target of 512 instead of 480 at base 16 removes 32 chain hashes from every valid verification and raises expected signer salt trials by about 45%. KOC1 uses the central target of 480. Analytic cost details and the security assumptions appear in [the algorithm description](cryptography.md).
