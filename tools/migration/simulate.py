"""Model independent KOC2 launches. Offline fixtures only, no wallet or RPC."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DIMENSIONS = ("compute", "transient", "storage")
SOMPI_PER_KAS = 100_000_000


def number(value, name, minimum=1):
    if type(value) is not int or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    return value


def capacity(limits, mass, share):
    """Allocate the same percentage of each mass dimension in every block."""
    if number(share, "share") > 100:
        raise ValueError("share must be at most 100 percent")
    slots = {}
    for key in DIMENSIONS:
        budget = number(limits[key], key) * share // 100
        cost = number(mass[key], key, 0)
        if cost:
            slots[key] = budget // cost
    if not slots:
        raise ValueError("at least one mass must be positive")
    count = min(slots.values())
    return count, [key for key, value in slots.items() if value == count]


def schedule(wallets, per_block, bps, waves, interval):
    """Compute peak queue and final block for evenly spaced, front-loaded batches."""
    number(per_block, "transactions per block", 0)
    if number(waves, "waves") > number(wallets, "wallets"):
        raise ValueError("waves cannot exceed wallets")
    gap = number(interval, "interval") * number(bps, "blocks per second")
    if not per_block:
        return {"peak_queue": wallets, "completion_blocks": None, "completion_seconds": None}

    # The first batches have one more wallet if the split is uneven. Integer
    # service per gap either drains every batch or never empties the queue early.
    size, excess = divmod(wallets, waves)
    last_arrival = (waves - 1) * gap
    remaining = max(size, wallets - last_arrival * per_block)
    peak = max(size + bool(excess), remaining)
    blocks = last_arrival + (remaining + per_block - 1) // per_block
    return {
        "peak_queue": peak,
        "completion_blocks": blocks,
        "completion_seconds": (blocks + bps - 1) // bps,
    }


def kas_amount(sompi):
    whole, fraction = divmod(sompi, SOMPI_PER_KAS)
    return f"{whole}.{fraction:08d}".rstrip("0").rstrip(".")


def validate_options(wallets, shares, waves, interval, multiplier):
    number(multiplier, "fee multiplier")
    number(interval, "interval")
    if number(waves, "waves") > number(wallets, "wallets"):
        raise ValueError("waves cannot exceed wallets")
    if not shares or any(number(s, "share") > 100 for s in shares):
        raise ValueError("provide shares between 1 and 100 percent")
    if len(set(shares)) != len(shares):
        raise ValueError("duplicate block share")


def simulate(data, wallets, shares, waves, interval, multiplier):
    validate_options(wallets, shares, waves, interval, multiplier)
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("scenario"), str)
        or not data["scenario"].strip()
    ):
        raise ValueError("expected a named scenario in a measurement object")
    if number(data["sompi_per_kas"], "sompi_per_kas") != SOMPI_PER_KAS:
        raise ValueError(f"expected {SOMPI_PER_KAS} sompi per KAS")
    if not isinstance(data["profiles"], list) or not data["profiles"]:
        raise ValueError("expected a nonempty list of transaction profiles")
    if "output_sompi" in data:
        number(data["output_sompi"], "vault output")
    seen = set()
    results = []
    for row in data["profiles"]:
        inputs = number(row["inputs"], "inputs")
        if inputs in seen:
            raise ValueError(f"duplicate profile for {inputs} inputs")
        seen.add(inputs)
        if "script_units" in row:
            units = row["script_units"]
            if not isinstance(units, list) or len(units) != inputs:
                raise ValueError("expected one script unit count per input")
            for value in units:
                number(value, "script units", 0)
        fee = number(row["relay_floor_sompi"], "relay floor") * multiplier
        for share in shares:
            slots, limiting = capacity(data["limits"], row["mass"], share)
            timing = schedule(wallets, slots, data["blocks_per_second"], waves, interval)
            results.append(
                {
                    "inputs": inputs,
                    "share_percent": share,
                    "limiting_dimensions": limiting,
                    "transactions_per_block": slots,
                    "total_estimated_bytes": wallets
                    * number(row["estimated_tx_bytes"], "tx bytes"),
                    "assumed_fee_per_tx_sompi": fee,
                    "total_assumed_fee_kas": kas_amount(wallets * fee),
                    **timing,
                }
            )
    return {
        "scenario": data["scenario"],
        "wallets": wallets,
        "waves": waves,
        "wave_interval_seconds": interval if waves > 1 else None,
        "fee_multiplier": multiplier,
        "fixtures": data,
        "results": results,
    }


def print_table(result):
    spacing = f" every {result['wave_interval_seconds']:,} s" if result["waves"] > 1 else ""
    print(
        f"{result['scenario']} | {result['wallets']:,} wallets | {result['waves']} wave(s){spacing}"
        f" | {result['fixtures']['blocks_per_second']} blocks/s | {result['fee_multiplier']}x relay floor"
    )
    if "output_sompi" in result["fixtures"]:
        amount = kas_amount(result["fixtures"]["output_sompi"])
        print(
            f"Output per vault: {amount} KAS. Other balances require new storage mass measurements."
        )
    print("Inputs  Share   Tx/block   Finish (s)   Peak queue   Fee model (KAS)   Limiting mass")
    for row in result["results"]:
        seconds = row["completion_seconds"]
        finish = f"{seconds:,}" if seconds is not None else "no fit"
        print(
            f"{row['inputs']:6}  {row['share_percent']:4}%  {row['transactions_per_block']:9,}"
            f"  {finish:>11}  {row['peak_queue']:11,}  {row['total_assumed_fee_kas']:>16}"
            f"   {', '.join(row['limiting_dimensions'])}"
        )
    print("Each row models the entire population. Fees assume all launches, even for no-fit rows.")
    print(
        "The demo fee estimate excludes storage mass. No relay acceptance or live fees are predicted."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wallets", type=int, default=1_000_000)
    parser.add_argument(
        "--shares",
        nargs="+",
        type=int,
        default=[10, 25, 100],
        help="percentages of each block mass limit reserved for launches",
    )
    parser.add_argument("--waves", type=int, default=1, help="even batches, first at time zero")
    parser.add_argument("--interval", type=int, default=3600, help="seconds between batches")
    parser.add_argument(
        "--fee-multiplier", type=int, default=1, help="multiple of the demo relay floor"
    )
    parser.add_argument("--fixtures", type=Path, help="read saved JSON instead of running Rust")
    parser.add_argument("--offline", action="store_true", help="use only cached Cargo dependencies")
    parser.add_argument("--json", action="store_true", help="emit inputs, assumptions and results")
    args = parser.parse_args()
    validate_options(args.wallets, args.shares, args.waves, args.interval, args.fee_multiplier)
    if args.fixtures:
        data = json.loads(args.fixtures.read_text(encoding="utf-8"))
    else:
        cmd = ["cargo", "run", "--quiet", "--locked"]
        if args.offline:
            cmd.append("--offline")
        cmd.extend(["--bin", "receive-vault", "--", "--migration-demo"])
        data = json.loads(subprocess.check_output(cmd, cwd=ROOT))
    result = simulate(
        data, args.wallets, args.shares, args.waves, args.interval, args.fee_multiplier
    )
    if args.json:
        print(json.dumps(result, indent=2, allow_nan=False))
    else:
        print_table(result)


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as err:
        sys.exit(f"Migration simulation failed: {err}")
