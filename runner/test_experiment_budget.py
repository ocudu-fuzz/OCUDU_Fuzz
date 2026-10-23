"""Time-budget experiments: seed rule, recorded settings, identical libFuzzer flags per arm, empty-seed refusal."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent

MOCK = r"""#!/usr/bin/env python3
import json, os, sys
log = os.environ.get("ARGV_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps([os.path.basename(sys.argv[0])] + sys.argv[1:]) + "\n")
if os.environ.get("MOCK_CRASH"):   # a finding right after INITED, so run.py restarts until the deadline
    print("#2\tINITED cov: 1 ft: 1 corp: 1/1b exec/s: 0 rss: 30Mb")
    print("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2 bp 0x3 sp 0x4")
    print("    #0 0x1 in parser /src/p.cpp:1:1")
    print("    #1 0x2 in LLVMFuzzerTestOneInput /src/h.cpp:2:1")
    print("SUMMARY: AddressSanitizer: heap-buffer-overflow /src/p.cpp:1:1 in parser")
    sys.exit(86)
print("stat::number_of_executed_units: 100")
"""


class BudgetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.build = self.base / "build"
        (self.build / "harnesses").mkdir(parents=True)
        self.plain, self.aware = "rlc_status_fuzzer", "rlc_status_fa_fuzzer"
        paths = {}
        for name in (self.plain, self.aware):   # one file per arm so the argv log tells the arms apart
            paths[name] = self.base / name
            paths[name].write_text(MOCK)
            paths[name].chmod(0o755)
        (self.build / "harnesses/manifest.tsv").write_text(
            "name\tlayer\tpath\n%s\trlc\t%s\n%s\trlc\t%s\n" % (self.plain, paths[self.plain], self.aware,
                                                                    paths[self.aware]))
        self.runs = 0
        (self.build / "harnesses/build_info.txt").write_text("build_mode=fuzz\n")
        seeds = self.base / "seeds" / self.plain
        seeds.mkdir(parents=True)
        (seeds / "sample").write_bytes(b"same PDU")
        self.cfg = {"name": "t", "reps": 2, "budget": {"seconds": 2}, "base_seed": 100,
                    "seed_dir": str(seeds.parent),
                    "arms": {"baseline": {"status": self.plain}, "field-aware": {"status": self.aware}}}
        self.argv_log = self.base / "argv.log"

    def experiment(self, *extra, env=None):
        cfg = self.base / "config.json"
        cfg.write_text(json.dumps(self.cfg))
        self.runs += 1
        out = self.base / ("experiments%d" % self.runs)
        p = subprocess.run([sys.executable, str(ROOT / "runner/experiment.py"), str(cfg), "--build-dir", str(self.build),
                            "--out", str(out), *extra], capture_output=True, text=True, timeout=120,
                           env=dict(os.environ, ARGV_LOG=str(self.argv_log), **(env or {})))
        directory = next(out.iterdir())
        return p, directory, json.loads((directory / "experiment.json").read_text())

    def argv_lines(self):
        return [json.loads(line) for line in self.argv_log.read_text().splitlines()]

    # --- recorded settings / seeds -------------------------------------------------------------------------
    def test_seed_rule_budget_and_effective_settings_are_recorded(self):
        self.cfg["parallel"] = 1
        p, directory, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["status"], "completed")
        self.assertEqual(index["budget"], {"seconds": 2})
        self.assertEqual(index["seed_rule"]["rep_stride"], 1000000)
        self.assertEqual(index["seed_rule"]["base_seed"], 100)
        self.assertEqual(sorted({(r["rep"], r["seed"]) for r in index["runs"]}), [(0, 100), (1, 1000100)])
        for run in index["runs"]:
            self.assertEqual(run["parallel"], 1)
            self.assertEqual(run["libfuzzer"], {"timeout": 5, "rss_limit_mb": 2048, "max_len": 4096, "extra_args": []})
            run_json = json.loads((Path(run["run_dir"]) / "run.json").read_text())
            self.assertEqual(run_json["parallel"], 1)            # effective value, recorded before the run starts
            self.assertEqual(run_json["budget"], {"seconds": 2, "cases": None})
            self.assertEqual(run_json["libfuzzer"], run["libfuzzer"])
        self.assertEqual(index["effective"]["parallel"], 1)

    def test_effective_parallel_default_is_recorded_not_zero(self):
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertGreaterEqual(index["runs"][0]["parallel"], 1)  # run.py default, not the requested 0
        self.assertEqual(index["parallel_requested"], 0)

    def test_cli_parallel_overrides_config(self):
        self.cfg["parallel"] = 1
        p, _, index = self.experiment("--parallel", "2")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["parallel_requested"], 2)
        self.assertEqual({r["parallel"] for r in index["runs"]}, {2})

    def test_defaults_are_unchanged_without_options(self):
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["libfuzzer_requested"], {})
        for argv in self.argv_lines():
            self.assertIn("-timeout=5", argv)
            self.assertIn("-rss_limit_mb=2048", argv)
            self.assertIn("-max_len=4096", argv)
            self.assertFalse([a for a in argv if a.startswith("-len_control")])

    def test_libfuzzer_options_reach_both_arms_identically(self):
        self.cfg["libfuzzer"] = {"timeout": 7, "max_len": 128, "len_control": 0}
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["libfuzzer_requested"], self.cfg["libfuzzer"])
        by_binary = {}
        for argv in self.argv_lines():
            flags = sorted(a for a in argv[1:] if a.startswith(("-timeout=", "-rss_limit_mb=", "-max_len=", "-len_control=")))
            by_binary.setdefault(argv[0], set()).add(tuple(flags))
        self.assertEqual(set(by_binary), {self.plain, self.aware})
        for flag_sets in by_binary.values():                  # the same flags for both arms, in every rep
            self.assertEqual(flag_sets, {("-len_control=0", "-max_len=128", "-rss_limit_mb=2048", "-timeout=7")})
        for run in index["runs"]:
            self.assertEqual(run["libfuzzer"], {"timeout": 7, "rss_limit_mb": 2048, "max_len": 128,
                                                "extra_args": ["-len_control=0"]})

    def test_invalid_options_are_refused_in_preflight(self):
        for key, value, text in (("libfuzzer", {"bogus": 1}, "unknown libfuzzer option"),
                                 ("libfuzzer", {"timeout": 0}, "libfuzzer.timeout"),
                                 ("libfuzzer", {"len_control": -1}, "libfuzzer.len_control"),
                                 ("parallel", -1, "parallel must be"), ("seed_stride", 0, "seed_stride")):
            with self.subTest(key=key, value=value):
                cfg = dict(self.cfg)
                self.cfg = dict(cfg, **{key: value})
                p, _, index = self.experiment()
                self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
                self.assertEqual(index["status"], "failed")
                self.assertIn(text, index["error"])
                self.assertEqual(index["runs"], [])
                self.cfg = cfg

    # --- seed ranges -------------------------------------------------------------------------------------
    def test_seed_ranges_of_reps_do_not_overlap_even_for_a_restart_heavy_campaign(self):
        self.cfg["reps"] = 3
        self.cfg["budget"] = {"seconds": 2}
        p, _, index = self.experiment(env={"MOCK_CRASH": "1"})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)  # exit 1 (findings) is accepted
        ranges = {}
        for run in index["runs"]:
            segments = run["max_segments"][self.plain if run["arm"] == "baseline" else self.aware]
            self.assertGreater(segments, 3)                        # it did restart repeatedly
            ranges.setdefault(run["rep"], set()).update(range(run["seed"], run["seed"] + segments))
        reps = sorted(ranges)
        for a, b in zip(reps, reps[1:]):
            self.assertFalse(ranges[a] & ranges[b], "seed ranges of rep %d and %d overlap" % (a, b))

    def test_run_that_could_reach_the_next_reps_seeds_fails(self):
        self.cfg["seed_stride"] = 3
        p, _, index = self.experiment(env={"MOCK_CRASH": "1"})
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertEqual(index["status"], "failed")
        self.assertIn("seed_stride", index["error"])

    def test_committed_configs_cannot_overlap_at_the_documented_restart_rate(self):
        # noise-baseline: ~3,600 segments in 600 s for MAC without skip; stride is 1,000,000 by default.
        for name in ("m4-prelim.json", "m6-axis1.json"):
            cfg = json.loads((ROOT / "runner/experiments" / name).read_text())
            stride = cfg.get("seed_stride", 1000000)
            self.assertGreater(stride, 100 * 3606)
            seeds = [cfg["base_seed"] + stride * k for k in range(cfg["reps"])]
            self.assertEqual(len(set(seeds)), cfg["reps"])

    # --- committed configs -------------------------------------------------------------------------------
    def test_committed_configs_use_time_budgets_and_leave_open_decisions_unset(self):
        m4 = json.loads((ROOT / "runner/experiments/m4-prelim.json").read_text())
        m6 = json.loads((ROOT / "runner/experiments/m6-axis1.json").read_text())
        self.assertEqual((m4["reps"], m4["budget"]), (1, {"seconds": 600}))
        self.assertEqual((m6["reps"], m6["budget"]), (5, {"seconds": 600}))
        self.assertEqual(list(m4["arms"]), ["baseline"])               # FA arm in M4: R4 decision
        for cfg in (m4, m6):
            self.assertFalse({"libfuzzer", "parallel", "seed_stride", "seed_corpora"} & set(cfg))
            self.assertIsNone(cfg["seed_dir"])                          # location pending: --seed-dir required

    # --- empty seeds -------------------------------------------------------------------------------------
    def test_missing_seeds_fail_instead_of_silently_starting_empty(self):
        self.cfg["seed_dir"] = None
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertEqual(index["status"], "failed")
        self.assertEqual(index["runs"], [])
        self.assertIn("--seed-dir", index["error"])
        self.assertIn("no seed corpus for status", index["error"])

    def test_allow_empty_seeds_is_an_explicit_smoke_test_opt_out(self):
        self.cfg["seed_dir"] = None
        p, _, index = self.experiment("--allow-empty-seeds")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(index["allow_empty_seeds"])
        self.assertIsNone(index["seed_corpora"]["status"]["source"])

    def test_explicit_empty_seed_directory_is_still_allowed(self):
        empty = self.base / "empty-seeds"
        (empty / "status").mkdir(parents=True)
        self.cfg["seed_dir"] = str(empty)
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertFalse(index["allow_empty_seeds"])

    def test_command_line_seed_dir_satisfies_a_null_config(self):
        self.cfg["seed_dir"] = None
        p, _, index = self.experiment("--seed-dir", str(self.base / "seeds"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["seed_dir"], str(self.base / "seeds"))


if __name__ == "__main__":
    unittest.main()
