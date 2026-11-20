"""Case counting (--runs budget, cases_total) when the harness counter is not one-per-execution; no OCUDU build."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

import run

ROOT = Path(__file__).resolve().parent.parent

# A harness that feeds several PDUs per input and calls count_input() once per PDU: 32 PDUs per execution here.
# MOCK_MODE picks how the segment ends.
MOCK = r"""#!/usr/bin/env python3
import os, struct, sys, time
mode = os.environ["MOCK_MODE"]
execs = 40
with open(os.environ["MOCK_ARGV_LOG"], "a") as argv_log:
    argv_log.write(" ".join(a for a in sys.argv[1:] if a.startswith("-runs=")) + "\n")
open(os.environ["OCUDU_FUZZ_STATS_FILE"], "wb").write(struct.pack("<QQ", execs * 32, execs * 16))
print("#2\tINITED cov: 10 ft: 10 corp: 1/1b exec/s: 0 rss: 30Mb")
if mode == "killed":
    # No final stats: the last status line is all libFuzzer left behind.
    print("#32\tpulse  cov: 10 ft: 10 corp: 1/1b lim: 4 exec/s: 16 rss: 30Mb", flush=True)
    time.sleep(60)
if mode == "crash":
    print("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2 bp 0x3 sp 0x4")
    print("    #0 0x1 in victim(unsigned char const*) /src/victim.cpp:10:3")
    print("    #1 0x2 in LLVMFuzzerTestOneInput /src/harness.cpp:20:3")
    print("SUMMARY: AddressSanitizer: heap-buffer-overflow /src/victim.cpp:10:3 in victim(unsigned char const*)")
print("stat::number_of_executed_units: %d" % execs)
sys.exit(86 if mode == "crash" else 0)
"""


class SegmentCasesTests(unittest.TestCase):
    FINAL = "#64\tpulse  cov: 1 ft: 1 corp: 1/1b exec/s: 9\nstat::number_of_executed_units: 100\n"
    STATUS_ONLY = "#64\tpulse  cov: 1 ft: 1 corp: 1/1b exec/s: 9\n"

    def test_final_stats_win_over_a_larger_harness_counter(self):
        valid = {"inputs": 3200, "accepted": 1600, "ratio": 0.5}
        self.assertEqual(run.segment_cases(self.FINAL, {"execs": 100}, valid), 100)

    def test_final_stats_win_over_a_smaller_or_missing_harness_counter(self):
        fewer = {"inputs": 99, "accepted": 0, "ratio": 0.0}
        self.assertEqual(run.segment_cases(self.FINAL, {"execs": 100}, fewer), 100)
        self.assertEqual(run.segment_cases(self.FINAL, {"execs": 100}, None), 100)

    def test_without_final_stats_the_larger_of_status_line_and_harness_counter_is_used(self):
        more = {"inputs": 90, "accepted": 0, "ratio": 0.0}
        fewer = {"inputs": 10, "accepted": 0, "ratio": 0.0}
        self.assertEqual(run.segment_cases(self.STATUS_ONLY, {"execs": 64}, more), 90)
        self.assertEqual(run.segment_cases(self.STATUS_ONLY, {"execs": 64}, fewer), 64)
        self.assertEqual(run.segment_cases(self.STATUS_ONLY, {"execs": 64}, None), 64)
        self.assertEqual(run.segment_cases("", {}, None), 0)

    def test_several_processes_keep_the_previous_estimate(self):
        # Two libFuzzer jobs share the counter file: 40 executions each, 80 in the harness counter. Whether both
        # jobs, one job or no job printed final stats, the result is what the runner computed before: max().
        counter = {"inputs": 80, "accepted": 0, "ratio": 0.0}
        both = self.FINAL.replace(": 100", ": 40") * 2
        one = self.FINAL.replace(": 100", ": 40") + self.STATUS_ONLY
        for log in (both, one, self.STATUS_ONLY * 2):
            with self.subTest(log=log):
                self.assertEqual(run.segment_cases(log, {"execs": 40}, counter, one_process=False), 80)
        # A log with several final-stats blocks is not taken as one count even without the flag.
        self.assertEqual(run.segment_cases(both, {"execs": 40}, counter), 80)

    def test_multi_process_flags_are_recognised(self):
        self.assertTrue(run.runs_one_process([]))
        self.assertTrue(run.runs_one_process(["-len_control=100", "-jobs=0", "-fork=0"]))
        for arg in ("-jobs=2", "-workers=4", "-fork=1"):
            with self.subTest(arg=arg):
                self.assertFalse(run.runs_one_process(["-len_control=100", arg]))


class MultiPduHarnessTests(unittest.TestCase):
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

    def run_mock(self, mode, *extra):
        out = self.base / ("runs-" + mode)
        cmd = [sys.executable, str(ROOT / "runner/run.py"), "--build-dir", str(self.build), "--out", str(out),
               "--run-id", "t", "--grace", "0"] + list(extra)
        self.argv_log = self.base / ("argv-" + mode)
        env = dict(os.environ, MOCK_MODE=mode, MOCK_ARGV_LOG=str(self.argv_log))
        p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
        records = [json.loads(line) for line in (out / "t/results.jsonl").read_text().splitlines()]
        summary = json.loads((out / "t/summary.json").read_text())[0]
        return p, records, summary

    def test_cases_are_executions_and_valid_stays_per_pdu(self):
        p, records, summary = self.run_mock("ok", "--time", "2")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["cases_total"], 40)
        self.assertEqual(records[0]["valid"], {"inputs": 1280, "accepted": 640, "ratio": 0.5})
        self.assertEqual((summary["cases"], summary["execs"], summary["valid_inputs"], summary["valid_ratio"]),
                         (40, 40, 1280, 0.5))

    def test_multi_process_flag_keeps_the_previous_estimate(self):
        # The mock ignores -jobs; what is checked is that run.py stops trusting final stats once the flag is given.
        p, records, summary = self.run_mock("ok", "--time", "2", "--libfuzzer-arg=-jobs=2")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual((records[0]["cases_total"], summary["cases"]), (1280, 1280))

    def test_case_budget_is_spent_in_executions_across_restarts(self):
        # 40 executions (1280 PDUs) per crashing segment, budget 100 executions: restart until 120 >= 100.
        # Counting PDUs would end the campaign after the first segment.
        p, records, summary = self.run_mock("crash", "--runs", "100")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)      # a finding that is not in known_signatures
        self.assertEqual([r["class"] for r in records], ["sanitizer"] * 3)
        self.assertEqual([r["cases_total"] for r in records], [40, 80, 120])
        self.assertEqual((summary["cases"], summary["valid_inputs"]), (120, 3840))
        # the budget handed to each segment is what is left in executions, not in PDUs
        self.assertEqual(self.argv_log.read_text().split(), ["-runs=100", "-runs=60", "-runs=20"])

    def test_killed_segment_falls_back_to_the_harness_counter(self):
        # --time 3 --grace 2: the mock is killed about 4 s after its start, long after it wrote the counter and
        # the status line even on a slow machine.
        p, records, _ = self.run_mock("killed", "--time", "3", "--grace", "2")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)      # incomplete_run
        self.assertEqual(records[0]["class"], "wall_timeout")
        self.assertEqual(records[0]["stats"]["execs"], 32)          # last status line
        self.assertEqual(records[0]["cases_total"], 1280)           # overcount, documented in segment_cases()
        self.assertTrue(any(w.startswith("incomplete_run") for w in records[0]["warnings"]))


if __name__ == "__main__":
    unittest.main()
