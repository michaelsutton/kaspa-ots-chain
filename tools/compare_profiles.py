"""Compile alternate fixed-sum verifiers and compare their static footprint."""

import argparse
import json
import math
import os
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "contracts" / "chain_vault.ag"
ARGENTC = ROOT.parent / "argent-lang" / "argent" / "target" / "debug" / (
    "argentc.exe" if os.name == "nt" else "argentc"
)


def mean_trials(radix, full_lanes, target, tail_radix):
    # Count bounded compositions of target by inclusion/exclusion.
    valid = 0
    for tail in range(tail_radix):
        subtotal = target - tail
        valid += sum(
            (-1) ** j * math.comb(full_lanes, j)
            * math.comb(subtotal - j * radix + full_lanes - 1, full_lanes - 1)
            for j in range(subtotal // radix + 1)
        )
    return 2**256 / valid


def endpoint(radix, name="endpoint"):
    lines = [f"fn {name}(byte[] node, int digit) -> byte[32] {{", "    byte[32] x = byte[32](node);"]
    for bit in range(radix.bit_length() - 1):
        steps = 1 << bit
        # Bit j of radix-1-digit is the complement of bit j of digit.
        if steps * 2 == radix:
            condition = f"digit < {steps}"
        else:
            condition = f"digit % {steps * 2} < {steps}"
        lines.append(f"    if ({condition}) {{")
        # Keep expression depth modest for the byte-wide comparison.
        for offset in range(0, steps, 4):
            count = min(4, steps - offset)
            expr = "blake3(byte[](" * count + "x" + "))" * count
            lines.append(f"        x = {expr};")
        lines.append("    }")
    return "\n".join(lines + ["    return x;", "}"])


def recovering(radix, target):
    digit_bits = radix.bit_length() - 1
    digits_per_byte = 8 // digit_bits
    lines = [
        "fn recover_key(byte[32] digest, byte[] proof) -> byte[32] {",
        f"    require(proof.length == {32 * 32 * digits_per_byte});",
        '    byte[] ends = byte[]("KOC1/pk");',
        "    int sum = 0;",
        "    for (i, 0, 32, 32) {",
        "        int octet = unsigned(digest[i]);",
    ]
    for lane in range(digits_per_byte):
        shift = 8 - (lane + 1) * digit_bits
        digit = f"octet / {1 << shift}" if shift else "octet"
        if lane:
            digit = f"({digit}) % {radix}"
        offset = f"{32 * digits_per_byte} * i"
        lines += [
            f"        int d{lane} = {digit};",
            f"        ends = byte[](ends + endpoint(proof.slice({offset} + {32 * lane}, "
            f"{offset} + {32 * (lane + 1)}), d{lane}));",
            f"        sum = sum + d{lane};",
        ]
    return "\n".join(lines + ["    }", f"    require(sum == {target});", "    return blake3(ends);", "}"])


def unaligned_recovery(bits, target):
    """Read big-endian contiguous digit windows, including a shorter final digit."""
    radix = 1 << bits
    group_bytes = math.lcm(bits, 8) // 8
    groups, tail_bytes = divmod(32, group_bytes)
    total_lanes = (256 + bits - 1) // bits
    lines = [
        "fn recover_key(byte[32] digest, byte[] proof) -> byte[32] {",
        f"    require(proof.length == {32 * total_lanes});",
        '    byte[] ends = byte[]("KOC1/pk");',
        "    int sum = 0;",
        f"    for (i, 0, {groups}, {groups}) {{",
    ]
    def append_group(count, byte_offset, proof_offset, indent):
        for j in range(count):
            lines.append(f"{indent}int oct{j} = unsigned(digest[{byte_offset} + {j}]);")
        for index, start in enumerate(range(0, 8 * count, bits)):
            width = min(bits, 8 * count - start)
            byte, used = divmod(start, 8)
            available = 8 - used
            value = f"oct{byte}" if used == 0 else f"(oct{byte} % {1 << available})"
            if width < available:
                value = f"{value} / {1 << (available - width)}"
            elif width > available:
                extra = width - available
                value = f"{value} * {1 << extra} + oct{byte + 1} / {1 << (8 - extra)}"
            fn = "endpoint" if width == bits else "tail_endpoint"
            lines.extend([
                f"{indent}int d{index} = {value};",
                f"{indent}ends = byte[](ends + {fn}(proof.slice({proof_offset} + {32 * index}, "
                f"{proof_offset} + {32 * (index + 1)}), d{index}));",
                f"{indent}sum = sum + d{index};",
            ])
    full_group_lanes = 8 * group_bytes // bits
    append_group(group_bytes, f"{group_bytes} * i", f"{full_group_lanes * 32} * i", "        ")
    lines.append("    }")
    append_group(tail_bytes, str(groups * group_bytes), str(groups * full_group_lanes * 32), "    ")
    lines.extend([f"    require(sum == {target});", "    return blake3(ends);", "}"])
    tail_width = 256 % bits
    return "\n\n".join([endpoint(radix), endpoint(1 << tail_width, "tail_endpoint"), "\n".join(lines)])


def profile_source(source, radix, target):
    # Preserve the authoritative actor, transaction policy and state fields.
    start = source.index("fn ", source.index("state VaultState"))
    end = source.index("actor Vault owns")
    bits = radix.bit_length() - 1
    verifier = unaligned_recovery(bits, target) if 8 % bits else endpoint(radix) + "\n\n" + recovering(radix, target)
    return source[:start] + verifier + "\n\n" + source[end:]


def compile_profile(compiler, source, work):
    work.mkdir()
    (work / "vault.ag").write_text(source, encoding="utf-8")
    result = subprocess.run(
        [str(compiler), "build", "vault.ag", "--out", "build"],
        cwd=work, capture_output=True, text=True,
    )
    if result.returncode:
        raise RuntimeError(f"compiler failed for {work.name}\n{result.stdout}\n{result.stderr}")
    artifact = json.loads((work / "build" / "artifact.json").read_text(encoding="utf-8"))
    plans = artifact["argent"]["template_plan"]["templates"]
    # Current Argent keys templates by ID. Older artifacts stored a list.
    if isinstance(plans, dict):
        plans = plans.values()
    template = next(p for p in plans if p["actor"] == "Vault")["actor_type_handle"]["template"]
    # One byte[32] state field encodes to a one-byte push and 32 bytes.
    return len(template["prefix"]) + 33 + len(template["suffix"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--argentc", type=Path, default=ARGENTC)
    args = parser.parse_args()
    compiler = args.argentc.resolve()
    source = SOURCE.read_text(encoding="utf-8")
    # Each probe is compiled in isolation. Inline the shared verifier at its
    # original position so candidates can replace it without an import tree.
    source = source.replace('import "./ots.ag";', '', 1)
    source = source.replace("actor Vault owns", (SOURCE.parent / "ots.ag").read_text(encoding="utf-8") + "\nactor Vault owns", 1)
    profiles = [("shipped", 16, 480), ("generated", 16, 512)]
    for bits in range(2, 9):
        radix = 1 << bits
        full, remainder = divmod(256, bits)
        max_sum = (radix - 1) * full + (1 << remainder) - 1
        profiles.append(("generated", radix, max_sum // 2))
    print("| Source | Radix | Sum | Redeem B | Salt + words + link B | Combined B | Verify chain hashes | Mean trials |", flush=True)
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |", flush=True)
    with tempfile.TemporaryDirectory(prefix="koc1-profiles-") as temp:
        for kind, radix, target in profiles:
            full, remainder = divmod(256, radix.bit_length() - 1)
            tail_radix = 1 << remainder
            lanes = full + int(remainder > 0)
            candidate = source if kind == "shipped" else profile_source(source, radix, target)
            redeem = compile_profile(compiler, candidate, Path(temp) / f"{kind}-{radix}-{target}")
            witness = 32 * (lanes + 2)
            verify_hashes = (radix - 1) * full + tail_radix - 1 - target
            print(f"| {kind} | {radix} | {target} | {redeem:,} | {witness:,} | "
                  f"{redeem + witness:,} | {verify_hashes:,} | {mean_trials(radix, full, target, tail_radix):,.2f} |", flush=True)


if __name__ == "__main__":
    main()
