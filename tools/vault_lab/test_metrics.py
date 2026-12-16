"""Small parser fixtures. No wallet, network or Rust build needed."""

import unittest

from metrics import (
    KOC1_ROWS,
    KOC2,
    check_capacity,
    compare_docs,
    one,
    payment,
    profiles,
)
from run import baseline_changes, report


class MetricTests(unittest.TestCase):
    inbox = (
        "Sweep estimated_tx_bytes=7651 script_bytes=[109, 7081, 66] live_redeem=[102, 7073, 0] "
        "units=[631, 14587, 100001] compute=9481 transient=30604 storage=0 "
        "mass_only_capacity=32 relay_floor_sompi=1530200"
    )

    def test_inbox_totals_include_sponsor(self):
        row = payment(self.inbox, "Sweep")
        self.assertEqual(row["units_by_input"], [631, 14587, 100001])
        self.assertEqual(row["units"], 115219)
        self.assertEqual(row["input_bytes"], 7256)
        self.assertEqual(row["storage"], 0)

    def test_missing_and_duplicate_cases(self):
        for lines in ([], ["Sweep a", "Sweep b"]):
            with self.assertRaises(ValueError):
                one(lines, "Sweep")

    def test_bad_output_cannot_look_like_a_zero(self):
        for output in (
            self.inbox.replace("storage=0", "storage=?"),
            self.inbox.replace("109, ", ""),
            self.inbox + " units=[2]",
        ):
            with self.assertRaises(ValueError):
                payment(output, "Sweep")

    def test_single_input(self):
        row = payment(
            "step 1 txid=123 input_script_bytes=8718 estimated_tx_bytes=9005 "
            "script_units=178770 compute_budget=17 compute_mass=11435 transient_mass=36020 "
            "storage_mass=1011 p2sh_sigops=0 relay_fee_floor_sompi=1801000",
            "step 1",
        )
        self.assertEqual(row["relay_floor_sompi"], 1801000)
        self.assertNotIn("txid", row)

    def test_profile_formatting_and_duplicate_keys(self):
        line = "| **Generated** | 64 | 1,330 | 9,393 | 1,440 | 10,833 | 1,331 | 301.39 |"
        self.assertEqual(profiles(line)[("generated", 64, 1330)][2], "10833")
        with self.assertRaises(ValueError):
            profiles(line + "\n" + line)

    def test_change_report(self):
        row = payment(self.inbox, "Sweep")
        result = {
            "revision": "test",
            "rust": "rustc",
            "tests": 1,
            "cases": {"Sweep": row},
            "profiles": {},
            "limits": {},
            "drift": ["modified table"],
        }
        text = report(result, {"cases": {"Sweep": {"units": 115218}}})
        self.assertIn("115,218 → 115,219 (+1)", text)
        self.assertIn("modified table", text)

    def test_capacity_checks_zero_and_limiting_dimensions(self):
        cases = {"Sweep": payment(self.inbox, "Sweep")}
        limits = {"compute": 500000, "transient": 1000000, "storage": 500000}
        check_capacity(cases, limits)
        with self.assertRaisesRegex(ValueError, "reported capacity"):
            check_capacity(cases, {**limits, "transient": 900000})
        cases = {"KOC1": {"compute": 11435, "transient": 36020, "storage": 1011}}
        check_capacity(cases, limits)
        self.assertEqual(cases["KOC1"]["capacity"], 27)

    def test_baseline_tracks_membership_inputs_and_profiles(self):
        before = {
            "cases": {"old": {}, "same": {"units_by_input": [2, 1]}},
            "profiles": {"p": ["11"], "old": []},
            "limits": {},
        }
        after = {
            "cases": {"new": {}, "same": {"units_by_input": [1, 2]}},
            "profiles": {"p": ["12"], "new": []},
            "limits": {},
        }
        self.assertEqual(baseline_changes(before, before), [])
        text = "\n".join(baseline_changes(after, before))
        for change in (
            "cases / old removed",
            "cases / new added",
            "[2, 1] → [1, 2]",
            "profiles / p",
            "profiles / old removed",
            "profiles / new added",
        ):
            self.assertIn(change, text)

    def test_documentation_checks(self):
        # Minimal fixtures isolate one table and the capacity paragraph.
        limits = {"compute": 500000, "transient": 1000000, "storage": 500000}
        row = dict.fromkeys(KOC1_ROWS.values(), 1)
        row.update(
            compute=11435,
            transient=36020,
            storage=1011,
            capacity=27,
            live_redeem=[1],
            units_by_input=[1],
        )
        cases = dict.fromkeys(["KOC1", "Rollover", "Lamport", *KOC2, "Full deposit sweep"], row)
        profile = "| Shipped | 16 | 480 | 10 | 2 | 12 | 480 | 92.66 |"
        line = "| Complete input script | 1 B | 1 B |"
        capacity = (
            "27 independent KOC1 payments. The transient limit of 1,000,000 "
            "divided by 36,020 gives 27. Compute and storage allow 43 and 494."
        )

        def check(table, paragraph):
            files = {
                "README.md": table,
                "docs/measurements.md": paragraph,
                "docs/profiles.md": profile,
            }
            errors = compare_docs(
                cases, profiles(profile), limits, lambda path: files.get(path, "")
            )
            return [e for e in errors if "Complete input script" in e or "KOC1 block capacity" in e]

        self.assertEqual(check(line, capacity), [])
        for bad in ("", line + "\n" + line, line.replace("1 B", "2 B")):
            self.assertEqual(len(check(bad, capacity)), 1)
        self.assertEqual(len(check(line, capacity.replace("494", "495"))), 1)


if __name__ == "__main__":
    unittest.main()
