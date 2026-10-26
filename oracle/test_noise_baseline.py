"""noise_baseline must cope with summary.json values that are None (contract §3.1, timing_valid=false)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import noise_baseline  # noqa: E402

SEED = {"seeds": 3, "seed_reports": False, "deterministic": True}


def summary(**kw):
    base = {"target": "mac_ul_sch_pdu_fuzzer", "execs": 1000, "exec_per_sec": 500, "cov": 42, "timing_valid": True,
            "duration_s": 60.0, "findings": []}
    base.update(kw)
    return base


class TableRowTests(unittest.TestCase):
    def test_normal_summary(self):
        row = noise_baseline.table_row("t", SEED, summary(), 2, 1.0, 0)
        self.assertIn("| 1000 | 500 | 42 |", row)
        self.assertNotIn("시간 무효", row)

    def test_none_exec_per_sec_does_not_raise(self):
        # A salvaged finding (WSL2) makes run.py write exec_per_sec=null; '%d' % None used to raise TypeError.
        row = noise_baseline.table_row("t", SEED, summary(exec_per_sec=None, timing_valid=False), 1, 1.0, 1)
        self.assertIn("| 1000 | - (시간 무효) | 42 |", row)
        self.assertIn("1 (-/분, 시간 무효)", row)          # per-minute rate divides by an invalid duration
        self.assertNotIn("/분)", row.replace("-/분, 시간 무효)", ""))

    def test_old_summary_without_timing_field(self):
        s = summary(exec_per_sec=7)
        del s["timing_valid"]
        self.assertIn("| 7 |", noise_baseline.table_row("t", SEED, s, 0, 1.0, 0))


if __name__ == "__main__":
    unittest.main()
