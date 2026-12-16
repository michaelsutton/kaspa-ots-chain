"""Parse the public offline demos and check their published measurement tables."""

import json
import re

KOC2 = {
    "Unsigned receive": "Ordinary donor tops up Vault",
    "Direct payment with self-paid fee": "Vault pays ordinary SPK, self-paid fee",
    "Owner payment before receipt (alternative)": "Vault pays ordinary SPK, separate sponsor and sponsor change",
    "Vault-to-vault credit with unsigned receiver": "Vault credits another Vault, separate sponsor",
    "Two independent vaults, same-ID Receipt and ordinary payee": "Two vaults batch a Receipt and a Direct payment, separate sponsor",
    "Permissionless receipt claim": "Receipt delivers its full value, separate sponsor",
}
KOC1_ROWS = {
    "Compiled redeem script": "redeem",
    "Full input signature script": "input_bytes",
    "Consensus transaction size estimate": "estimated_tx_bytes",
    "Executed VM script units": "units",
    "Declared input compute budget": "compute_budget",
    "Compute mass": "compute",
    "Transient mass": "transient",
    "Contextual storage mass": "storage",
    "P2SH signature-op count": "p2sh_sigops",
    "Calculated default relay fee floor (sompi)": "relay_floor_sompi",
}
KOC2_FIELDS = ("estimated_tx_bytes", "compute", "transient", "storage", "capacity")
ALIASES = {
    "input_script_bytes": "input_bytes",
    "script_bytes": "input_bytes",
    "script_units": "units",
    "live_redeem_bytes": "live_redeem",
    "compute_mass": "compute",
    "transient_mass": "transient",
    "storage_mass": "storage",
    "mass_only_txs_per_block": "capacity",
    "mass_only_capacity": "capacity",
    "default_relay_fee_floor_sompi": "relay_floor_sompi",
    "relay_fee_floor_sompi": "relay_floor_sompi",
}


def one(lines, label):
    matches = [line for line in lines if line.startswith(label + " ")]
    if len(matches) != 1:
        raise ValueError(f"{label}: expected one row, found {len(matches)}")
    return matches[0]


def payment(output, label):
    line = one(output.splitlines(), label)
    fields = {}
    for key, raw in re.findall(r"(\w+)=(\[[\d, ]+\]|\d+)(?=\s|$)", line):
        if key == "txid":
            continue
        key = ALIASES.get(key, key)
        if key in fields:
            raise ValueError(f"{label}: duplicate {key}")
        fields[key] = json.loads(raw)
    for key in ("input_bytes", "units"):
        if isinstance(fields.get(key), list):
            fields[key + "_by_input"] = fields[key]
            fields[key] = sum(fields[key])
    required = {
        "estimated_tx_bytes",
        "input_bytes",
        "units",
        "compute",
        "transient",
        "storage",
        "relay_floor_sompi",
    }
    if "units_by_input" in fields:
        required.add("capacity")
        if not (
            len(fields["units_by_input"])
            == len(fields.get("input_bytes_by_input", []))
            == len(fields.get("live_redeem", []))
            > 0
        ):
            raise ValueError(f"{label}: inconsistent input counts")
    else:
        required.update(("compute_budget", "p2sh_sigops"))
    if required - fields.keys():
        raise ValueError(f"{label}: missing {sorted(required - fields.keys())}")
    if any(type(fields[k]) is not int for k in required):
        raise ValueError(f"{label}: expected numeric metrics")
    return fields


def check_capacity(cases, limits):
    """Use the tightest nonzero mass dimension, as in the receive-vault demo."""
    for name, case in cases.items():
        counts = {key: limit // case[key] for key, limit in limits.items() if case[key]}
        if not counts:
            raise ValueError(f"{name}: all mass dimensions are zero")
        capacity = min(counts.values())
        if case.setdefault("capacity", capacity) != capacity:
            raise ValueError(f"{name}: reported capacity differs from mass limits")


def measurements(koc1, lamport, koc2, inbox):
    cases = {}
    for name, output, label in [
        ("KOC1", koc1, "step 1"),
        ("Rollover", koc1, "step 2 (rollover)"),
        ("Lamport", lamport, "Lamport step 1"),
    ]:
        cases[name] = payment(output, label)
        cases[name]["redeem"] = int(one(output.splitlines(), "Vault redeem script:").split()[3])
    for label in [*KOC2, "Same owner proof after receive, replacement sponsor"]:
        cases[label] = payment(koc2, label)
    for label in ("Ordinary sender payment", "Full deposit sweep"):
        cases[label] = payment(inbox, label)
    line = one(koc1.splitlines(), "Block mass limits:")
    match = re.fullmatch(r"Block mass limits: compute=(\d+) transient=(\d+) storage=(\d+)", line)
    if not match:
        raise ValueError("Malformed block mass limits")
    limits = dict(zip(("compute", "transient", "storage"), map(int, match.groups())))
    check_capacity(cases, limits)
    return cases, limits


def rows(markdown):
    for line in markdown.splitlines():
        if line.startswith("|"):
            yield [c.strip().replace("**", "") for c in line.strip("|").split("|")]


def profiles(markdown):
    result = {}
    for cells in rows(markdown):
        if cells[0].lower() not in ("shipped", "generated"):
            continue
        if len(cells) != 8:
            raise ValueError(f"Malformed profile {cells}")
        key = (cells[0].lower(), *[int(v.replace(",", "")) for v in cells[1:3]])
        if key in result:
            raise ValueError(f"Duplicate or malformed profile {key}")
        result[key] = [v.replace(",", "") for v in cells[3:]]
    if not result:
        raise ValueError("No compiler profiles found")
    return result


def compare_docs(cases, sweep, limits, read):
    """Compare by row name so reordering or adding prose does not affect checks."""
    problems = []

    def compare(path, expected, first_only=False):
        table = list(rows(read(path)))
        for name, values in expected.items():
            found = [row[1:] for row in table if row[0] == name]
            if len(found) != 1:
                problems.append(f"{path} / {name}: expected one row, found {len(found)}")
                continue
            actual = found[0][:1] if first_only else found[0]
            if actual != values:
                problems.append(
                    f"{path} / {name}: documented {' | '.join(actual)}, measured {' | '.join(values)}"
                )

    def values(field, names, suffix=""):
        return [f"{cases[n][field]:,}{suffix}" for n in names]

    compare(
        "docs/measurements.md",
        {
            row: values(
                field,
                ["KOC1", "Rollover", "Lamport"],
                " B" if field in ("redeem", "input_bytes", "estimated_tx_bytes") else "",
            )
            for row, field in KOC1_ROWS.items()
        },
    )
    compare(
        "README.md",
        {
            "Complete input script": values("input_bytes", ["KOC1", "Lamport"], " B"),
            "Executed VM units": values("units", ["KOC1", "Lamport"]),
        },
    )
    compare(
        "docs/receive-vault.md",
        {row: [f"{cases[label][k]:,}" for k in KOC2_FIELDS] for label, row in KOC2.items()},
    )
    s = cases["Full deposit sweep"]
    compare(
        "docs/deposit-inbox.md",
        {
            "Inbox redeem script": [f"{s['live_redeem'][0]:,} B"],
            "Inbox input VM units": [f"{s['units_by_input'][0]:,}"],
            "Estimated full sweep bytes": [f"{s['estimated_tx_bytes']:,}"],
            "Compute / transient / storage mass": [
                " / ".join(f"{s[k]:,}" for k in ("compute", "transient", "storage"))
            ],
            "Independent sweeps per otherwise empty block": [str(s["capacity"])],
        },
        first_only=True,
    )
    direct = cases["Direct payment with self-paid fee"]
    readme = read("README.md")
    claims = [
        f"{direct['capacity']} post-quantum vault payments per block",
        f"{direct['live_redeem'][0]:,}-byte redeem script",
        f"estimated {direct['estimated_tx_bytes']:,} bytes",
        f"{direct['capacity']} self-funded outgoing payments",
        f"{s['capacity']} sponsored Inbox sweeps",
        f"{cases['Vault-to-vault credit with unsigned receiver']['capacity']} sponsored vault-to-vault credits",
    ]
    for claim in claims:
        if not re.search(r"(?<![\d,])" + re.escape(claim), readme):
            problems.append(f"README.md / expected claim: {claim}")
    # Check the three published per-dimension counts against the same mainnet
    # parameters as the demo. Allow changes to the surrounding wording.
    koc1 = cases["KOC1"]
    counts = [limits[key] // koc1[key] for key in ("compute", "storage")]
    expected = [
        koc1["capacity"],
        limits["transient"],
        koc1["transient"],
        limits["transient"] // koc1["transient"],
        *counts,
    ]
    paragraphs = [p for p in read("docs/measurements.md").split("\n\n") if "independent KOC1" in p]
    if (
        len(paragraphs) != 1
        or [int(n.replace(",", "")) for n in re.findall(r"(?<!\w)\d+(?:,\d{3})*", paragraphs[0])]
        != expected
    ):
        problems.append(f"docs/measurements.md / KOC1 block capacity: expected {expected}")
    published = profiles(read("docs/profiles.md"))
    for key in sorted(sweep.keys() | published.keys()):
        if published.get(key) != sweep.get(key):
            label = "/".join(map(str, key))
            before = " | ".join(published.get(key, ["missing"]))
            after = " | ".join(sweep.get(key, ["missing"]))
            problems.append(f"docs/profiles.md / {label}: documented {before}, measured {after}")
    return problems
