"""Mutation counter (contract H11 proposal) on the runner side: separate file, H10 file untouched."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent

MOCK = r"""#!/usr/bin/env python3
import os, struct, sys
mode = os.environ.get("MOCK_MODE", "both")
if mode in ("both", "valid-only"):
    open(os.environ["OCUDU_FUZZ_STATS_FILE"], "wb").write(struct.pack("<QQ", 1000, 400))
if mode == "both":
    open(os.environ["OCUDU_FUZZ_MUTATION_STATS_FILE"], "wb").write(struct.pack("<QQ", 1000, 250))
if mode == "wrong-size":
    open(os.environ["OCUDU_FUZZ_MUTATION_STATS_FILE"], "wb").write(struct.pack("<QQQ", 1, 1, 1))
if mode == "no-calls":
    open(os.environ["OCUDU_FUZZ_MUTATION_STATS_FILE"], "wb").write(struct.pack("<QQ", 0, 0))
print("stat::number_of_executed_units: 1000")
"""


class MutationStatsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.build = self.base / "build"
        (self.build / "harnesses").mkdir(parents=True)
        binary = self.base / "mock_fuzzer"
        binary.write_text(MOCK)
        binary.chmod(0o755)
        (self.build / "harnesses/manifest.tsv").write_text("name\tlayer\tpath\nmock_fuzzer\trlc\t%s\n" % binary)

    def run_mock(self, mode):
        out = self.base / ("runs-" + mode)
        env = dict(__import__("os").environ, MOCK_MODE=mode)
        p = subprocess.run([sys.executable, str(ROOT / "runner/run.py"), "--build-dir", str(self.build), "--out", str(out),
                            "--run-id", "t", "--time", "2", "--grace", "0"], capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        record = json.loads((out / "t/results.jsonl").read_text().splitlines()[0])
        summary = json.loads((out / "t/summary.json").read_text())[0]
        return record, summary, out / "t/mock_fuzzer/logs"

    def test_counter_is_read_from_its_own_file_and_does_not_disturb_the_valid_counter(self):
        record, summary, logs = self.run_mock("both")
        self.assertEqual(record["mutation"], {"calls": 1000, "fallback": 250, "ratio": 0.25})
        self.assertEqual(record["valid"], {"inputs": 1000, "accepted": 400, "ratio": 0.4})
        self.assertEqual((summary["fallback_ratio"], summary["mutate_calls"], summary["valid_ratio"]), (0.25, 1000, 0.4))
        self.assertEqual((logs / "segment-000.valid.bin").stat().st_size, 16)      # H10 file layout unchanged
        self.assertEqual((logs / "segment-000.mutation.bin").stat().st_size, 16)

    def test_harness_that_does_not_report_gives_none_not_zero(self):
        for mode in ("valid-only", "wrong-size", "no-calls"):
            with self.subTest(mode=mode):
                record, summary, _ = self.run_mock(mode)
                self.assertIsNone(record["mutation"])
                self.assertIsNone(summary["fallback_ratio"])
                self.assertEqual(summary["mutate_calls"], 0)
                if mode == "valid-only":
                    self.assertEqual(record["valid"]["inputs"], 1000)               # valid ratio unaffected


if __name__ == "__main__":
    unittest.main()
