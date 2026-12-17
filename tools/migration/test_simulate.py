"""Small deterministic checks with no node or Cargo dependencies."""

import json
import subprocess
import sys
import unittest
from itertools import product
from pathlib import Path

from simulate import capacity, kas_amount, schedule, simulate

REFERENCE = Path(__file__).with_name("launch.json")


def sample():
    return json.loads(REFERENCE.read_text(encoding="utf-8"))


LIMITS = sample()["limits"]
MASS = sample()["profiles"][0]["mass"]


class SimulationTests(unittest.TestCase):
    def test_share_applies_before_rounding(self):
        self.assertEqual(capacity(LIMITS, MASS, 100), (299, ["compute"]))
        self.assertEqual(capacity(LIMITS, MASS, 10), (29, ["compute"]))
        self.assertEqual(capacity(LIMITS, {**MASS, "storage": 0}, 25), (74, ["compute"]))
        self.assertEqual(capacity(LIMITS, {**MASS, "storage": 8000}, 100), (62, ["storage"]))

    def test_tied_limits_and_no_fit(self):
        self.assertEqual(capacity(LIMITS, LIMITS, 100), (1, ["compute", "transient", "storage"]))
        count, _ = capacity(LIMITS, LIMITS, 99)
        result = schedule(51, count, 10, 3, 5)
        self.assertIsNone(result["completion_seconds"])
        self.assertEqual(result["peak_queue"], 51)

    def test_last_partial_block_and_second(self):
        self.assertEqual(schedule(300, 299, 10, 1, 1)["completion_blocks"], 2)
        self.assertEqual(schedule(2991, 299, 10, 1, 1)["completion_seconds"], 2)

    def test_batch_scheduler_matches_individual_blocks(self):
        for wallets, slots, waves, bps, interval in product(
            [7, 23, 50], [1, 2, 9, 29], [1, 3, 5], [1, 4, 10], [1, 2, 7]
        ):
            queue = peak = block = released = 0
            while released < wallets or queue:
                wave, remainder = divmod(block, interval * bps)
                if remainder == 0 and wave < waves:
                    batch = wallets // waves + int(wave < wallets % waves)
                    released += batch
                    queue += batch
                    peak = max(peak, queue)
                queue = max(0, queue - slots)
                block += 1
            result = schedule(wallets, slots, bps, waves, interval)
            self.assertEqual(result["completion_blocks"], block)
            self.assertEqual(result["peak_queue"], peak)
            self.assertEqual(result["completion_seconds"], (block + bps - 1) // bps)

    def test_queue_carries_over_across_all_waves(self):
        # Ten arrivals every two seconds and one transaction per second.
        row = schedule(50, 1, 1, 5, 2)
        self.assertEqual(row, {"peak_queue": 42, "completion_blocks": 50, "completion_seconds": 50})

    def test_sompi_are_rendered_exactly_without_exponents(self):
        self.assertEqual(kas_amount(1), "0.00000001")
        self.assertEqual(kas_amount(100000000), "1")
        self.assertEqual(kas_amount(10**36 + 1), "1" + "0" * 28 + ".00000001")

    def test_fees_use_the_floor_not_the_fixture_fee(self):
        data = sample()
        row = simulate(data, 1000000, [10], 1, 1, 2)["results"][0]
        self.assertEqual(row["total_assumed_fee_kas"], "3342")
        self.assertEqual(row["total_estimated_bytes"], 301000000)

    def test_many_waves_and_exact_fee(self):
        data = sample()
        data["profiles"][0]["relay_floor_sompi"] = 1
        row = simulate(data, 10**30 + 1, [10], 1, 1, 1)["results"][0]
        self.assertEqual(row["total_assumed_fee_kas"], "10000000000000000000000.00000001")
        timing = schedule(1_000_000, 1, 1, 1_000_000, 1)
        self.assertEqual(timing["completion_blocks"], 1_000_000)
        self.assertEqual(timing["peak_queue"], 1)

    def test_wrong_units_ambiguous_profiles_and_empty_scenario(self):
        data = sample()
        row = data["profiles"][0]
        for edit in [
            {"scenario": " "},
            {"scenario": None},
            {"sompi_per_kas": 1},
            {"profiles": []},
            {"profiles": [row, row]},
            {"profiles": [{**row, "script_units": [1, 2]}]},
            {"profiles": [{**row, "script_units": [False]}]},
        ]:
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                simulate({**data, **edit}, 51, [25], 1, 1, 1)

    def test_invalid_options_fail_before_opening_fixtures(self):
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                str(Path(__file__).with_name("simulate.py")),
                "--wallets",
                "1",
                "--waves",
                "2",
                "--fixtures",
                "does-not-exist.json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("waves cannot exceed wallets", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_invalid_inputs(self):
        for slots in (-1, 0.1, True):
            with self.assertRaises(ValueError):
                schedule(7, slots, 10, 2, 1)
        for shares in ([], [20, 20]):
            with self.assertRaises(ValueError):
                simulate(sample(), 51, shares, 1, 1, 1)
        for share in (-1, 0, 101, True):
            with self.assertRaises(ValueError):
                capacity(LIMITS, MASS, share)
        with self.assertRaises(ValueError):
            capacity(LIMITS, dict.fromkeys(MASS, 0), 50)
        with self.assertRaises(ValueError):
            schedule(1, 1, 10, 2, 1)


if __name__ == "__main__":
    unittest.main()
