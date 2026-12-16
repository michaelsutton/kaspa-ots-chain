"""Kaspa Vault Lab. Run against a trusted local kaspa-ots-chain checkout."""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from metrics import compare_docs, measurements, profiles


def run(*cmd):
    print("+", *cmd, file=sys.stderr, flush=True)
    result = subprocess.run(cmd, check=False, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    if result.returncode:
        print(result.stdout, file=sys.stderr)
        result.check_returncode()
    return result.stdout


def measure(offline):
    flags = ["--locked"] + (["--offline"] if offline else [])

    def demo(binary, *args):
        return run("cargo", "run", *flags, "--quiet", "--bin", binary, "--", *args)

    data, limits = measurements(
        demo("kaspa-ots-chain"),
        demo("kaspa-ots-chain", "--lamport"),
        demo("receive-vault"),
        run(
            "cargo",
            "test",
            *flags,
            "--test",
            "deposit_inbox",
            "ordinary_send_and_sponsored_sweep",
            "--",
            "--exact",
            "--nocapture",
        ),
    )
    # Use the same compiler revision as the Rust tests, including for path dependencies.
    host = re.search(r"^host: (.+)$", run("rustc", "-vV"), re.MULTILINE).group(1)
    meta = json.loads(
        run("cargo", "metadata", *flags, "--format-version", "1", "--filter-platform", host)
    )
    (argent,) = [pkg for pkg in meta["packages"] if pkg["name"] == "argent"]
    build = run(
        "cargo",
        "build",
        *flags,
        "--manifest-path",
        argent["manifest_path"],
        "--target-dir",
        meta["target_directory"],
        "--bin",
        "argentc",
        "--message-format=json",
    )
    artifacts = [json.loads(line) for line in build.splitlines()]
    (compiler,) = [
        m["executable"]
        for m in artifacts
        if m.get("executable") and m["target"]["name"] == "argentc"
    ]
    sweep = profiles(run(sys.executable, "tools/compare_profiles.py", "--argentc", compiler))
    shipped = sweep[("shipped", 16, 480)]
    if int(shipped[0]) != data["KOC1"]["redeem"]:
        raise ValueError("Compiled KOC1 profile does not match the live KOC1 script")
    return data, sweep, limits


def verify(offline):
    run("cargo", "fmt", "--all", "--", "--check")
    vectors = run(sys.executable, "tools/signature_vectors.py")
    if vectors != Path("tests/vectors/signatures.json").read_text(encoding="utf-8"):
        raise ValueError("Python signatures differ from tests/vectors/signatures.json")
    tests = run("cargo", "test", "--locked", *(["--offline"] if offline else []))
    counts = re.findall(r"^test result: ok\. (\d+) passed", tests, re.MULTILINE)
    if not counts or not sum(map(int, counts)):
        raise ValueError("Cargo reported no passing tests")
    return sum(map(int, counts))


def baseline_changes(current, previous):
    """Keep arrays ordered so moving work between inputs remains visible."""
    changes = []
    for group in ("cases", "profiles", "limits"):
        old, new = previous.get(group, {}), current[group]
        for name in sorted(old.keys() | new.keys()):
            label = f"{group} / {name}"
            if name not in old or name not in new:
                changes.append(f"- {label} " + ("added" if name in new else "removed"))
                continue
            before, after = old[name], new[name]
            if group != "cases":
                if before != after:
                    changes.append(f"- {label} {before} → {after}")
                continue
            for key in sorted(before.keys() | after.keys()):
                a, b = before.get(key, "missing"), after.get(key, "missing")
                if a == b:
                    continue
                if isinstance(a, int) and isinstance(b, int):
                    delta = f"{a:,} → {b:,} ({b - a:+,})"
                else:
                    delta = f"{a} → {b}"
                changes.append(f"- {label} / {key} {delta}")
    return changes


def report(result, baseline=None):
    rows = [
        "# Kaspa Vault Lab",
        "",
        f"**{len(result['drift'])} documentation discrepancies**"
        if result.get("drift")
        else "**All checked rows match.**",
        "",
        f"Revision `{result['revision']}` · {result['rust']} · {result['tests']} Rust tests passed",
        "",
        "Formatting and signature fixtures matched. Offline VM measurements use synthetic inputs.",
        "VM units and input bytes are totals across inputs. Capacity assumes independent transactions in an otherwise empty block.",
        "",
        "| Payment | Input B | Tx B | VM units | Compute | Transient | Storage | Tx/block |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, case in result["cases"].items():
        fields = (
            "input_bytes",
            "estimated_tx_bytes",
            "units",
            "compute",
            "transient",
            "storage",
            "capacity",
        )
        values = [f"{case[k]:,}" if k in case else "—" for k in fields]
        rows.append(f"| {name} | " + " | ".join(values) + " |")
    rows += [
        "",
        f"## Compiler profiles ({len(result['profiles'])})",
        "",
        "| Profile | Redeem B | Witness B | Combined B | Verify hashes | Mean trials |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, values in result["profiles"].items():
        rows.append(f"| {name} | " + " | ".join(values) + " |")
    if baseline is not None:
        rows.extend(["", "## Changes from previous measurements", ""])
        changes = baseline_changes(result, baseline)
        rows.extend(changes or ["No changes to scenarios, block limits or compiler profiles."])
    for title, key in [
        ("Documentation discrepancies", "drift"),
        ("Changes from base documentation", "base_diff"),
    ]:
        if key in result:
            rows.extend(["", "## " + title, ""])
            rows.extend(["- " + item for item in result[key]] or ["All checked rows match."])
    return "\n".join(rows) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--out", type=Path, help="Defaults to REPO/target/vault-lab")
    parser.add_argument("--offline", action="store_true", help="Require cached Cargo dependencies")
    parser.add_argument("--baseline", type=Path, help="Previous measurements.json for comparison")
    parser.add_argument(
        "--base-ref", help="Git revision whose published tables should also be compared"
    )
    args = parser.parse_args()
    base = json.loads(args.baseline.read_text(encoding="utf-8")) if args.baseline else None
    out = (args.out or args.repo / "target/vault-lab").resolve()
    out.mkdir(parents=True, exist_ok=True)
    summary = out / "summary.md"
    snapshot = out / "measurements.json"
    # An interrupted run must never present a previous green result as current.
    if args.baseline and args.baseline.resolve() == snapshot:
        raise ValueError("Save the baseline outside the output directory before running")
    os.chdir(args.repo)
    summary.write_text("# Kaspa Vault Lab\n\nVerification incomplete. Check the command log.\n")
    snapshot.unlink(missing_ok=True)
    os.environ.setdefault("CARGO_PROFILE_DEV_DEBUG", "0")
    os.environ.setdefault("CARGO_PROFILE_TEST_DEBUG", "0")
    if args.base_ref:
        ref = run(
            "git", "rev-parse", "--verify", "--end-of-options", args.base_ref + "^{commit}"
        ).strip()
    if args.baseline and (not isinstance(base, dict) or not isinstance(base.get("cases"), dict)):
        raise ValueError("Expected a Vault Lab baseline with a cases object")
    revision = run("git", "rev-parse", "HEAD").strip()
    if run("git", "status", "--porcelain", "--untracked-files=normal").strip():
        revision += " (working tree modified)"
    passed = verify(args.offline)
    data, sweep, limits = measure(args.offline)
    result = {
        "revision": revision,
        "rust": run("rustc", "--version").strip(),
        "tests": passed,
        "cases": data,
        "limits": limits,
        "profiles": {"/".join(map(str, k)): v for k, v in sweep.items()},
        "drift": compare_docs(data, sweep, limits, lambda p: Path(p).read_text(encoding="utf-8")),
    }
    if args.base_ref:
        result["base_ref"] = ref
        result["base_diff"] = compare_docs(
            data, sweep, limits, lambda p: run("git", "show", f"{ref}:{p}")
        )
    snapshot.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    summary.write_text(report(result, base), encoding="utf-8")
    print(f"{passed} Rust tests, {len(data)} cases, {len(sweep)} profiles. Report: {summary}")
    for error in result["drift"]:
        print(error, file=sys.stderr)
    return 1 if result["drift"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as err:
        sys.exit(f"Vault Lab failed: {err}")
