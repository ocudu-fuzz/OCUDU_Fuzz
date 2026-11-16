"""Time-budget experiments: seed rule, recorded settings, flags per arm, seed refusal, engine-default warning."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "runner"))      # experiment.py imports run.py as a sibling module
import experiment  # noqa: E402

# Mock harness. MOCK_CRASHES=N: the first N runs of each campaign (counted per corpus directory) report a finding right
# after INITED and exit 86, so run.py restarts exactly N times; the next run exits 0. Deterministic, no timing involved.
MOCK = r"""#!/usr/bin/env python3
import hashlib, json, os, sys
log = os.environ.get("ARGV_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps([os.path.basename(sys.argv[0])] + sys.argv[1:]) + "\n")
env_log = os.environ.get("ENV_LOG")
if env_log:
    with open(env_log, "a") as f:
        f.write(json.dumps([os.path.basename(sys.argv[0]),
                            {k: v for k, v in os.environ.items() if k.startswith("OCUDU_MUTATE_")},
                            {k: os.environ.get(k) for k in ("ASAN_OPTIONS", "UBSAN_OPTIONS", "LSAN_OPTIONS")}]) + "\n")
crashes = int(os.environ.get("MOCK_CRASHES", "0"))
if crashes:
    counter = os.path.join(os.environ["MOCK_COUNTERS"], hashlib.sha1(sys.argv[1].encode()).hexdigest())
    done = int(open(counter).read()) if os.path.exists(counter) else 0
    open(counter, "w").write(str(done + 1))
    if done < crashes:
        print("#2\tINITED cov: 1 ft: 1 corp: 1/1b exec/s: 0 rss: 30Mb")
        print("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2 bp 0x3 sp 0x4")
        print("    #0 0x1 in parser /src/p.cpp:1:1")
        print("    #1 0x2 in LLVMFuzzerTestOneInput /src/h.cpp:2:1")
        print("SUMMARY: AddressSanitizer: heap-buffer-overflow /src/p.cpp:1:1 in parser")
        sys.exit(86)
print("stat::number_of_executed_units: 100")
"""

C_PLAIN = '#include <stdio.h>\nint main(void){puts("stat::number_of_executed_units: 100");return 0;}\n'
C_MUTATOR = ('#include <stddef.h>\nsize_t LLVMFuzzerCustomMutator(unsigned char*d,size_t n,size_t m,unsigned s)'
             '{(void)d;(void)m;(void)s;return n;}\n') + C_PLAIN

# noise-baseline.md: ~3,600 segments in 600 s for MAC without the known-crash skip (R1's temporary MAC harness).
MAC_SEGMENTS_IN_600S = 3606


class BudgetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.build = self.base / "build"
        (self.build / "harnesses").mkdir(parents=True)
        self.plain, self.aware = "rlc_status_fuzzer", "rlc_status_fa_fuzzer"
        self.paths = {}
        for name in (self.plain, self.aware):   # one file per arm so the argv log tells the arms apart
            self.paths[name] = self.base / name
            self.paths[name].write_text(MOCK)
            self.paths[name].chmod(0o755)
        self.write_manifest()
        (self.build / "harnesses/build_info.txt").write_text("build_mode=fuzz\n")
        seeds = self.base / "seeds" / self.plain
        seeds.mkdir(parents=True)
        (seeds / "sample").write_bytes(b"same PDU")
        self.cfg = {"name": "t", "reps": 2, "budget": {"seconds": 2}, "base_seed": 100,
                    "seed_dir": str(seeds.parent),
                    "arms": {"baseline": {"status": self.plain}, "field-aware": {"status": self.aware}}}
        self.argv_log = self.base / "argv.log"
        self.env_log = self.base / "env.log"
        self.counters = self.base / "counters"
        self.counters.mkdir()
        self.runs = 0
        self.repo = ROOT

    def write_manifest(self):
        (self.build / "harnesses/manifest.tsv").write_text(
            "name\tlayer\tpath\n" + "".join("%s\trlc\t%s\n" % item for item in self.paths.items()))

    def elf_pair(self, aware_source=C_MUTATOR):
        compiler = shutil.which("cc") or shutil.which("clang-18")
        if not compiler or not shutil.which("nm"):
            self.skipTest("C compiler and nm required")
        for name, source in ((self.plain, C_PLAIN), (self.aware, aware_source)):
            src = self.base / (name + ".c")
            src.write_text(source)
            out = self.base / (name + ".elf")
            subprocess.run([compiler, str(src), "-o", str(out)], check=True, timeout=30)
            self.paths[name] = out
        self.write_manifest()

    def repo_copy(self, patches=()):
        """Temporary copy of runner/ and oracle/ so that a test can patch run.py; patches = (old, new) pairs."""
        repo = self.base / "repo"
        shutil.copytree(ROOT / "runner", repo / "runner", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / "oracle", repo / "oracle", ignore=shutil.ignore_patterns("__pycache__"))
        run_py = repo / "runner/run.py"
        text = run_py.read_text()
        for old, new in patches:
            self.assertIn(old, text)
            text = text.replace(old, new)
        run_py.write_text(text)
        self.repo = repo
        return repo

    def experiment(self, *extra, env=None):
        cfg = self.base / "config.json"
        cfg.write_text(json.dumps(self.cfg))
        self.runs += 1
        out = self.base / ("experiments%d" % self.runs)
        p = subprocess.run([sys.executable, str(self.repo / "runner/experiment.py"), str(cfg), "--build-dir",
                            str(self.build), "--out", str(out), "--cov-build-dir", str(self.base / "nocov"), *extra],
                           capture_output=True, text=True, timeout=120,
                           env=dict({k: v for k, v in os.environ.items() if not k.startswith("OCUDU_MUTATE_")},
                                    ARGV_LOG=str(self.argv_log), ENV_LOG=str(self.env_log),
                                    MOCK_COUNTERS=str(self.counters), **(env or {})))
        directory = next(out.iterdir())
        return p, directory, json.loads((directory / "experiment.json").read_text())

    def argv_lines(self):
        return [json.loads(line) for line in self.argv_log.read_text().splitlines()]

    def env_by_binary(self):
        """ENV_LOG: binary name -> list of the OCUDU_MUTATE_* environments its runs saw."""
        by_binary = {}
        for line in self.env_log.read_text().splitlines():
            name, env, _ = json.loads(line)
            by_binary.setdefault(name, []).append(env)
        return by_binary

    def record_seeds(self, directory, rep, arm="baseline"):
        records = [json.loads(line) for line in (directory / arm / ("rep%d" % rep) / "results.jsonl").read_text().splitlines()]
        return sorted(r["seed"] for r in records)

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
            self.assertEqual(run_json["budget"], {"seconds": 2, "cases": None, "time_cap_s": None})
            self.assertEqual(run_json["libfuzzer"], run["libfuzzer"])
        self.assertEqual(index["effective"]["parallel"], 1)
        self.assertEqual(self.record_seeds(directory, 0), [100])
        self.assertEqual(self.record_seeds(directory, 1, "field-aware"), [1000100])

    def test_run_json_records_build_info_and_aslr(self):
        # D18 3 (ASLR state is only recorded), D18 9 + #50/#51 (skip-known and FA schema path/hash, R2/R4 request).
        digest = "ab" * 32
        (self.build / "harnesses/build_info.txt").write_text(
            "build_mode=fuzz\nskip_known=ON\nskip_known_env=1\nmac_schema_default=/repo/schemas/mac_ulsch_schema.json\n"
            "schema_sha256.mac_ulsch_schema.json=%s\n" % digest)
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        run_json = json.loads((Path(index["runs"][0]["run_dir"]) / "run.json").read_text())
        info = run_json["build_info"]
        self.assertEqual((info["skip_known"], info["skip_known_env"]), ("ON", "1"))
        self.assertEqual(info["mac_schema_default"], "/repo/schemas/mac_ulsch_schema.json")
        self.assertEqual(info["schema_sha256.mac_ulsch_schema.json"], digest)
        aslr = run_json["host"]["aslr"]
        self.assertEqual(set(aslr), {"randomize_va_space", "addr_no_randomize"})
        self.assertIn(aslr["randomize_va_space"], (None, 0, 1, 2))
        self.assertIn(aslr["addr_no_randomize"], (None, True, False))
        self.assertEqual(set(run_json["host"]), {"node", "cpus", "aslr"})      # host/build_info: no new keys

    def test_build_info_without_the_new_lines_has_no_skip_known_key(self):
        # builds from before this record: nothing is guessed
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        run_json = json.loads((Path(index["runs"][0]["run_dir"]) / "run.json").read_text())
        self.assertNotIn("skip_known", run_json["build_info"])

    def test_aslr_state_reads_proc_and_never_raises(self):
        import run
        from unittest import mock
        self.assertEqual(set(run.aslr_state()), {"randomize_va_space", "addr_no_randomize"})
        files = {"/proc/sys/kernel/randomize_va_space": "2\n", "/proc/self/personality": "00040000\n"}
        with mock.patch.object(run.Path, "read_text", autospec=True, side_effect=lambda self: files[str(self)]):
            self.assertEqual(run.aslr_state(), {"randomize_va_space": 2, "addr_no_randomize": True})
            files["/proc/self/personality"] = "00000000\n"
            self.assertEqual(run.aslr_state()["addr_no_randomize"], False)
        with mock.patch.object(run.Path, "read_text", autospec=True, side_effect=OSError("unreadable")):
            self.assertEqual(run.aslr_state(), {"randomize_va_space": None, "addr_no_randomize": None})
        with mock.patch.object(run.Path, "read_text", autospec=True, return_value="garbage"):
            self.assertEqual(run.aslr_state(), {"randomize_va_space": None, "addr_no_randomize": None})

    def test_effective_parallel_default_is_recorded_not_zero(self):
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertGreaterEqual(index["runs"][0]["parallel"], 1)  # run.py default, not the requested 0
        self.assertEqual(index["parallel_requested"], 0)

    def test_negative_cli_parallel_is_rejected_before_anything_runs(self):
        cfg = self.base / "config.json"
        cfg.write_text(json.dumps(self.cfg))
        p = subprocess.run([sys.executable, str(ROOT / "runner/experiment.py"), str(cfg), "--build-dir", str(self.build),
                            "--out", str(self.base / "neg"), "--parallel", "-1"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("--parallel must be >= 0", p.stderr)
        self.assertFalse((self.base / "neg").exists())

    def test_cli_parallel_zero_uses_the_config_value(self):
        self.cfg["parallel"] = 1
        p, _, index = self.experiment("--parallel", "0")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["parallel_requested"], 1)

    def test_cli_parallel_overrides_config_and_is_capped_by_the_target_count(self):
        self.cfg["parallel"] = 3
        p, _, index = self.experiment("--parallel", "2")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["parallel_requested"], 2)
        self.assertEqual({r["parallel"] for r in index["runs"]}, {1})   # one logical target -> one concurrent run
        run_json = json.loads((Path(index["runs"][0]["run_dir"]) / "run.json").read_text())
        self.assertEqual((run_json["parallel_requested"], run_json["parallel"]), (2, 1))

    def test_defaults_are_unchanged_without_options(self):
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["libfuzzer_requested"], {})
        for argv in self.argv_lines():
            self.assertIn("-timeout=5", argv)
            self.assertIn("-rss_limit_mb=2048", argv)
            self.assertIn("-max_len=4096", argv)
            self.assertFalse([a for a in argv if a.startswith("-len_control")])

    def test_libfuzzer_options_are_passed_as_the_same_flags_to_both_arms(self):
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
        self.assertEqual(index["engine_default_differs"], [])

    def test_invalid_options_are_refused_in_preflight(self):
        too_big_stride = 2 ** 31
        for key, value, text in (("libfuzzer", {"bogus": 1}, "unknown libfuzzer option"),
                                 ("libfuzzer", {"timeout": 0}, "libfuzzer.timeout"),
                                 ("libfuzzer", {"len_control": -1}, "libfuzzer.len_control"),
                                 ("parallel", -1, "parallel must be"), ("seed_stride", 0, "seed_stride"),
                                 ("base_seed", 0, "base_seed must be"), ("base_seed", "7", "base_seed must be"),
                                 ("seed_stride", too_big_stride, "32-bit")):
            with self.subTest(key=key, value=value):
                cfg = dict(self.cfg)
                self.cfg = dict(cfg, **{key: value})
                p, _, index = self.experiment()
                self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
                self.assertEqual(index["status"], "failed")
                self.assertIn(text, index["error"])
                self.assertEqual(index["runs"], [])
                self.cfg = cfg

    # --- the same flags are not the same engine settings ---------------------------------------------------
    def test_len_control_asymmetry_is_flagged_when_a_custom_mutator_arm_has_no_explicit_value(self):
        self.elf_pair()
        p, directory, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["engine_default_differs"], ["len_control"])
        self.assertIn("-len_control=0", p.stderr)
        self.assertIn("engine_default_differs", p.stderr)
        self.assertIn("두 arm 의 libFuzzer 기본값이 다름", (directory / "metrics.md").read_text())
        self.assertEqual(json.loads((directory / "metrics.json").read_text())["engine_default_differs"], ["len_control"])

    def test_no_warning_with_an_explicit_len_control_or_without_a_custom_mutator(self):
        self.elf_pair()
        self.cfg["libfuzzer"] = {"len_control": 100}
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["engine_default_differs"], [])
        self.assertNotIn("WARNING", p.stderr)
        self.cfg = dict(self.cfg, libfuzzer={}, arms={"baseline": {"status": self.plain}})
        p, _, index = self.experiment()
        self.assertEqual((p.returncode, index["engine_default_differs"]), (0, []))

    # --- seed ranges -------------------------------------------------------------------------------------
    def test_seed_ranges_of_reps_do_not_overlap_even_for_a_restart_heavy_campaign(self):
        self.cfg["reps"] = 3
        self.cfg["budget"] = {"seconds": 8}                                  # generous: the mock needs well under 1 s
        p, directory, index = self.experiment(env={"MOCK_CRASHES": "5"})   # exactly 5 restarts per campaign
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        seen = []
        for rep in range(3):
            seeds = self.record_seeds(directory, rep)
            self.assertEqual(seeds, [100 + 1000000 * rep + n for n in range(6)])
            seen.append(set(seeds))
        self.assertFalse(seen[0] & seen[1] or seen[1] & seen[2] or seen[0] & seen[2])
        self.assertEqual({max(r["max_segments"].values()) for r in index["runs"]}, {6})

    def test_run_that_could_reach_the_next_reps_seeds_fails(self):
        self.cfg["seed_stride"] = 3
        self.cfg["budget"] = {"seconds": 8}
        p, _, index = self.experiment(env={"MOCK_CRASHES": "5"})        # 6 segments, seeds s..s+5 > stride 3
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertEqual(index["status"], "failed")
        self.assertIn("exceeding seed_stride (3)", index["error"])
        self.assertIn("6 segments", index["error"])

    def test_guard_boundary_n_segments_fit_exactly_when_n_equals_the_stride(self):
        # 6 segments use seeds s..s+5; with stride 6 the next rep starts at s+6: no overlap, so no failure.
        self.cfg["seed_stride"] = 6
        self.cfg["budget"] = {"seconds": 8}
        p, directory, index = self.experiment(env={"MOCK_CRASHES": "5"})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.record_seeds(directory, 0), [100 + n for n in range(6)])
        self.assertEqual(self.record_seeds(directory, 1), [106 + n for n in range(6)])
        self.cfg["seed_stride"] = 5                                      # stride 5 < 6 segments: seed overlap
        p, _, index = self.experiment(env={"MOCK_CRASHES": "5"})
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)

    def test_committed_configs_leave_room_for_the_measured_restart_count(self):
        for name in ("m4-prelim.json", "m6-axis1.json"):
            cfg = json.loads((ROOT / "runner/experiments" / name).read_text())
            stride = cfg.get("seed_stride", 1000000)
            self.assertGreater(stride, 100 * MAC_SEGMENTS_IN_600S)          # two orders of magnitude of headroom
            self.assertLess(cfg["base_seed"] + stride * cfg["reps"], 2 ** 32)

    # --- settings must be the same for every run -----------------------------------------------------------
    def test_arm_that_ran_with_different_settings_fails_the_experiment(self):
        self.repo_copy([('"libfuzzer": {"timeout": args.timeout,',
                         '"libfuzzer": {"timeout": args.timeout + (1 if args.mode == "field-aware" else 0),')])
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertEqual(index["status"], "failed")
        self.assertIn("different parallel/libFuzzer settings", index["error"])

    def test_sigterm_ends_as_interrupted_not_running(self):
        import signal
        import time
        self.repo = ROOT
        cfg = self.base / "config.json"
        self.cfg["budget"] = {"seconds": 60}
        cfg.write_text(json.dumps(self.cfg))
        sleeper = self.base / "sleeper"
        sleeper.write_text("#!/usr/bin/env python3\nimport time\nprint('#2\\tINITED cov: 1 ft: 1 corp: 1/1b')\n"
                           "import sys; sys.stdout.flush(); time.sleep(30)\n")
        sleeper.chmod(0o755)
        self.paths[self.plain] = sleeper
        self.paths[self.aware] = sleeper
        self.write_manifest()
        out = self.base / "interrupted"
        proc = subprocess.Popen([sys.executable, str(ROOT / "runner/experiment.py"), str(cfg), "--build-dir",
                                 str(self.build), "--out", str(out)], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                # run.py writes run.json when it starts, i.e. after experiment.py installed its SIGTERM handler
                if out.exists() and list(out.glob("*/baseline/rep0/run.json")):
                    break
                time.sleep(0.2)
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=30)
        finally:
            if proc.poll() is None:
                proc.kill()
        self.assertEqual(proc.returncode, 130)
        index = json.loads(next(out.glob("*/experiment.json")).read_text())
        self.assertEqual(index["status"], "interrupted")
        self.assertIn("interrupted_at", index)

    def test_unexpected_errors_end_as_failed_not_running(self):
        self.repo_copy([('f.write(json.dumps(r, ensure_ascii=False) + "\\n")', 'f.write("{not json\\n")')])
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertEqual(index["status"], "failed")
        self.assertIn("unexpected error", index["error"])

    def test_missing_run_json_is_an_infrastructure_error(self):
        self.repo_copy([('(run_dir / "run.json").write_text(json.dumps(run_meta, indent=2, ensure_ascii=False))', 'pass')])
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("runner infrastructure error", index["error"])

    # --- budgets -----------------------------------------------------------------------------------------
    def test_case_budget_runs_end_to_end_and_is_not_recorded_as_a_week_of_seconds(self):
        self.cfg["budget"] = {"cases": 100}
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["status"], "completed")
        run_json = json.loads((Path(index["runs"][0]["run_dir"]) / "run.json").read_text())
        self.assertEqual(run_json["budget"], {"seconds": None, "cases": 100, "time_cap_s": 7 * 24 * 3600})

    def test_committed_configs_use_time_budgets_and_the_d18_engine_settings(self):
        m4 = json.loads((ROOT / "runner/experiments/m4-prelim.json").read_text())
        m6 = json.loads((ROOT / "runner/experiments/m6-axis1.json").read_text())
        self.assertEqual((m4["reps"], m4["budget"]), (1, {"seconds": 600}))
        self.assertEqual((m6["reps"], m6["budget"]), (5, {"seconds": 600}))
        self.assertEqual(list(m4["arms"]), ["baseline", "field-aware"])  # D24: M4 = baseline + field-aware (D18 8 changed)
        self.assertEqual(m4["arms"]["field-aware"], m6["arms"]["field-aware"])
        for cfg in (m4, m6):
            # D18 (10-26): parallel 4, -len_control=100 for both arms, timeout/rss/max_len recorded explicitly
            self.assertEqual(cfg["parallel"], 4)
            self.assertEqual(cfg["libfuzzer"], {"timeout": 5, "rss_limit_mb": 2048, "max_len": 4096, "len_control": 100})
            parallel, libfuzzer, _ = experiment.parse_run_options(cfg, cfg["reps"])   # accepted by the real validator
            self.assertEqual((parallel, libfuzzer), (4, cfg["libfuzzer"]))
            self.assertIn("--libfuzzer-arg=-len_control=100", experiment.libfuzzer_flags(libfuzzer))
            self.assertFalse({"seed_stride", "seed_corpora"} & set(cfg))
            self.assertIsNone(cfg["seed_dir"])                          # default lookup (D18 4); seeds not yet committed
        self.assertIn("len_control", m6["note"])

    def test_arms_baseline_filters_before_the_manifest_and_nm_preflight(self):
        self.elf_pair()
        missing = "rlc_status_fa_not_built_fuzzer"                  # in the config, not in the manifest (FA not built yet)
        self.cfg = dict(self.cfg, reps=1, arms={"baseline": {"status": self.plain}, "field-aware": {"status": missing}})
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)       # both arms: the unknown FA binary is refused
        self.assertIn("unknown binaries", index["error"])
        p, _, index = self.experiment("--arms", "baseline")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual({r["arm"] for r in index["runs"]}, {"baseline"})
        self.assertEqual(set(index["custom_mutator_checks"]), {self.plain})   # no nm check for the field-aware arm

    # --- seeds -------------------------------------------------------------------------------------------
    def test_missing_seeds_fail_instead_of_silently_starting_empty(self):
        self.cfg["seed_dir"] = None
        self.repo_copy()                                   # an isolated repo: corpus/ has no seeds
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertEqual(index["status"], "failed")
        self.assertEqual(index["runs"], [])
        self.assertIn("--seed-dir", index["error"])
        self.assertIn("no seed corpus for status", index["error"])

    def test_allow_empty_seeds_is_an_explicit_smoke_test_opt_out(self):
        self.cfg["seed_dir"] = None
        self.repo_copy()
        p, directory, index = self.experiment("--allow-empty-seeds")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(index["allow_empty_seeds"])
        self.assertIsNone(index["seed_corpora"]["status"]["source"])
        self.assertEqual(index["empty_seed_targets"], ["status"])
        self.assertIn("WARNING: empty seed corpus for status", p.stderr)
        metrics = json.loads((directory / "metrics.json").read_text())
        self.assertTrue(metrics["allow_empty_seeds"])
        self.assertEqual(metrics["empty_seed_targets"], ["status"])
        self.assertIn("--allow-empty-seeds", (directory / "metrics.md").read_text())

    def test_explicit_empty_seed_directory_is_allowed_but_reported(self):
        empty = self.base / "empty-seeds"
        (empty / "status").mkdir(parents=True)
        self.cfg["seed_dir"] = str(empty)
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertFalse(index["allow_empty_seeds"])
        self.assertEqual(index["empty_seed_targets"], ["status"])
        self.assertIn("WARNING: empty seed corpus", p.stderr)

    def test_command_line_seed_dir_satisfies_a_null_config(self):
        self.cfg["seed_dir"] = None
        p, _, index = self.experiment("--seed-dir", str(self.base / "seeds"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["seed_dir"], str(self.base / "seeds"))
        self.assertEqual(index["empty_seed_targets"], [])

    def test_default_lookup_in_the_target_directory_skips_readme(self):
        repo = self.repo_copy()
        seeds = repo / "corpus/rlc/rlc_status_fuzzer"
        seeds.mkdir(parents=True)
        (seeds / "sample").write_bytes(b"target seed")
        (seeds / "README.md").write_text("not a seed")
        self.cfg["seed_dir"] = None
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["seed_corpora"]["status"]["source"], str(seeds))
        self.assertEqual([f["name"] for f in index["seed_corpora"]["status"]["files"]], ["sample"])  # README skipped

    def test_default_lookup_falls_back_to_the_layer_directory_past_a_readme_only_target_directory(self):
        repo = self.repo_copy()
        target_dir = repo / "corpus/rlc/rlc_status_fuzzer"
        target_dir.mkdir(parents=True)
        (target_dir / "README.md").write_text("docs only")
        (target_dir / ".gitkeep").write_text("")
        layer_dir = repo / "corpus/rlc"
        (layer_dir / "layer-seed").write_bytes(b"layer level seed")
        (layer_dir / "README.md").write_text("docs, not a seed")
        self.cfg["seed_dir"] = None
        p, directory, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["seed_corpora"]["status"]["source"], str(layer_dir))
        self.assertEqual([f["name"] for f in index["seed_corpora"]["status"]["files"]], ["layer-seed"])
        self.assertEqual(sorted(q.name for q in (directory / "seeds/0").iterdir()), ["layer-seed"])  # README not copied

    def test_explicit_seed_directory_is_copied_unfiltered(self):
        seeds = self.base / "seeds" / self.plain
        (seeds / "README.md").write_text("explicit paths are copied as they are")
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(sorted(f["name"] for f in index["seed_corpora"]["status"]["files"]), ["README.md", "sample"])

    def test_readme_only_layer_directory_does_not_bypass_the_refusal(self):
        repo = self.repo_copy()
        (repo / "corpus/rlc").mkdir(parents=True)
        (repo / "corpus/rlc/README.md").write_text("documentation, not a seed")
        (repo / "corpus/rlc/.gitkeep").write_text("")
        self.cfg["seed_dir"] = None
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("no seed corpus for status", index["error"])

    # --- per-arm env ---------------------------------------------------------------------------------------
    PT = "rlc_status_pt_fuzzer"
    UNSET = {"value": None, "source": "unset"}
    FA = "OCUDU_MUTATE_FA_RATIO"
    MAC = "OCUDU_MUTATE_MAC_SCHEMA"

    def three_arms(self, passthrough_env=None):
        """baseline / field-aware / passthrough, each with its own mock binary so the env log tells them apart.
        passthrough is the LAST arm; its env defaults to the required explicit FA ratio 0."""
        self.paths[self.PT] = self.base / self.PT
        self.paths[self.PT].write_text(MOCK)
        self.paths[self.PT].chmod(0o755)
        self.write_manifest()
        self.cfg["reps"] = 1
        self.cfg["arms"]["passthrough"] = {"status": self.PT}
        self.cfg["arm_env"] = {"passthrough": {self.FA: "0"} if passthrough_env is None else passthrough_env}

    def run_json_of(self, entry):
        return json.loads((Path(entry["run_dir"]) / "run.json").read_text())

    def schema_file(self, content=b'{"schema": 1}'):
        path = self.base / "schema.json"
        path.write_bytes(content)
        return str(path)

    def assert_refused_before_any_run(self, text, *extra, env=None):
        self.argv_log.unlink(missing_ok=True)
        self.env_log.unlink(missing_ok=True)
        p, _, index = self.experiment(*extra, env=env)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertEqual(index["status"], "failed")
        self.assertIn("experiment preflight failed", index["error"])
        self.assertIn(text, index["error"])
        self.assertEqual(index["runs"], [])
        self.assertFalse(self.argv_log.exists() and self.argv_log.read_text())   # no harness ever started
        self.assertFalse(self.env_log.exists() and self.env_log.read_text())
        return index

    def test_arm_env_reaches_only_that_arms_runs_and_is_recorded(self):
        self.three_arms()
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["status"], "completed")        # arms differ on purpose: same-settings check not tripped
        self.assertEqual(index["arm_env"], self.cfg["arm_env"])
        self.assertEqual(index["inherited_runtime_env"], {})
        seen = self.env_by_binary()
        self.assertEqual(seen, {self.plain: [{}], self.aware: [{}], self.PT: [{self.FA: "0"}]})
        for entry in index["runs"]:
            expected = {self.FA: self.UNSET, self.MAC: self.UNSET}
            if entry["arm"] == "passthrough":
                expected[self.FA] = {"value": "0", "source": "arm"}
            self.assertEqual(entry["runtime_env"], expected)
            self.assertEqual(self.run_json_of(entry)["runtime_env"], expected)
            self.assertEqual(self.run_json_of(entry)["args"]["env"],
                             [self.FA + "=0"] if entry["arm"] == "passthrough" else [])

    def test_without_arm_env_nothing_is_passed_and_both_watched_keys_are_recorded_unset(self):
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual((index["arm_env"], index["inherited_runtime_env"]), ({}, {}))
        self.assertEqual(self.env_by_binary(), {self.plain: [{}, {}], self.aware: [{}, {}]})
        expected = {self.FA: self.UNSET, self.MAC: self.UNSET}
        for entry in index["runs"]:
            run_json = self.run_json_of(entry)
            self.assertEqual(run_json["args"]["env"], [])         # the experiment passed no --env
            self.assertEqual(run_json["runtime_env"], expected)
            self.assertEqual(entry["runtime_env"], expected)
        self.assertNotIn("WARNING: the environment has", p.stderr)

    def test_inherited_value_is_recorded_as_inherited_and_the_arm_value_wins(self):
        self.three_arms()
        p, _, index = self.experiment(env={self.FA: "50", "OCUDU_MUTATE_OTHER": "x"})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["inherited_runtime_env"], {self.FA: "50", "OCUDU_MUTATE_OTHER": "x"})
        self.assertIn("WARNING: the environment has OCUDU_MUTATE_FA_RATIO=50, OCUDU_MUTATE_OTHER=x", p.stderr)
        self.assertIn("inherited", p.stderr)
        both = {self.FA: "50", "OCUDU_MUTATE_OTHER": "x"}
        self.assertEqual(self.env_by_binary(), {self.plain: [both], self.aware: [both],
                                                self.PT: [dict(both, **{self.FA: "0"})]})
        for entry in index["runs"]:
            ratio = ({"value": "0", "source": "arm"} if entry["arm"] == "passthrough"
                     else {"value": "50", "source": "inherited"})
            self.assertEqual(entry["runtime_env"], {self.FA: ratio, self.MAC: self.UNSET,
                                                    "OCUDU_MUTATE_OTHER": {"value": "x", "source": "inherited"}})

    def test_invalid_arm_env_is_refused_in_preflight(self):
        for arm_env, text in (({"ghost": {self.FA: "0"}}, "unknown arm 'ghost'"),
                              ({"field-aware": "OCUDU_MUTATE_FA_RATIO=0"}, "arm_env[field-aware] must be an object"),
                              ({"field-aware": {self.FA: 0}}, "must be a string"),
                              ({"field-aware": {self.FA: True}}, "must be a string"),
                              ({"field-aware": {self.FA: None}}, "must be a string"),
                              ({"field-aware": {"ASAN_OPTIONS": "detect_leaks=0"}}, "ASAN_OPTIONS"),
                              ({"field-aware": {"UBSAN_OPTIONS": "x"}}, "sanitizer environment is fixed"),
                              ({"field-aware": {"OCUDU_FUZZ_SKIP_KNOWN": "1"}}, "OCUDU_FUZZ_SKIP_KNOWN"),
                              ({"field-aware": {"OCUDU_FUZZ_STATS_FILE": "/tmp/x"}}, "runner-managed"),
                              ({"field-aware": {"ocudu_mutate_x": "1"}}, "'ocudu_mutate_x' is not allowed"),
                              ({"field-aware": {"OCUDU_MUTATE_FA_RATI0": "10"}}, "unknown key: allowed keys are"),
                              ({"field-aware": {"OCUDU_MUTATE_OTHER": "1"}}, "'OCUDU_MUTATE_OTHER' is not allowed"),
                              ([{"field-aware": {self.FA: "10"}}], "arm_env must be an object"),
                              ("OCUDU_MUTATE_FA_RATIO=0", "arm_env must be an object")):
            with self.subTest(arm_env=arm_env):
                self.cfg["arm_env"] = arm_env
                self.assert_refused_before_any_run(text)

    def test_invalid_arm_env_values_are_refused_before_the_earlier_arms_run(self):
        for key, value, text in ((self.FA, "", "must not be empty"), (self.FA, "\u0000", "NUL"),
                                 (self.FA, "0\u0000", "NUL"), (self.FA, "\ud800", "lone surrogate"),
                                 (self.FA, "off", "canonical integer 0..100"), (self.FA, "0.5", "canonical integer"),
                                 (self.FA, " 0", "canonical integer"), (self.FA, "0 ", "canonical integer"),
                                 (self.FA, "101", "canonical integer"), (self.FA, "150", "canonical integer"),
                                 (self.FA, "-1", "canonical integer"), (self.FA, "+5", "canonical integer"),
                                 (self.FA, "00", "canonical integer"), (self.FA, "07", "canonical integer"),
                                 (self.MAC, "", "must not be empty"),
                                 (self.MAC, "schema.json", "absolute path of an existing file"),
                                 (self.MAC, str(self.base / "missing.json"), "absolute path of an existing file"),
                                 (self.MAC, str(self.base), "absolute path of an existing file")):
            with self.subTest(key=key, value=value):
                self.three_arms({key: value})          # invalid value on the LAST arm: baseline/field-aware must not run
                self.assert_refused_before_any_run(text)

    def run_py(self, *extra, env=None):
        out = self.base / "standalone"
        shutil.rmtree(out, ignore_errors=True)
        return subprocess.run([sys.executable, str(ROOT / "runner/run.py"), "--build-dir", str(self.build),
                               "--targets", self.plain, "--time", "2", "--out", str(out), "--run-id", "r", *extra],
                              capture_output=True, text=True, timeout=60,
                              env=dict({k: v for k, v in os.environ.items() if not k.startswith("OCUDU_MUTATE_")},
                                       ARGV_LOG=str(self.argv_log), ENV_LOG=str(self.env_log), **(env or {}))), out / "r"

    def test_run_py_env_option_is_validated_and_recorded(self):
        for items in (["NOEQUALS"], ["=x"], ["ASAN_OPTIONS=x"], ["OCUDU_FUZZ_SKIP_KNOWN=1"], ["OCUDU_MUTATE_FA_RATI0=5"],
                      ["OCUDU_MUTATE_OTHER=1"], [self.FA + "=1", self.FA + "=2"], [self.FA + "="], [self.FA + "=off"],
                      [self.FA + "=0.5"], [self.FA + "= 0"], [self.FA + "=101"], [self.FA + "=150"], [self.FA + "=-1"],
                      [self.MAC + "=schema.json"], [self.MAC + "=" + str(self.base / "missing.json")]):
            with self.subTest(items=items):
                p, run_dir = self.run_py(*["--env=%s" % i for i in items])
                self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
                self.assertIn("ERROR:", p.stderr)
                self.assertFalse(run_dir.exists())                  # refused before the run directory is created
        self.assertFalse(self.env_log.exists())
        p, run_dir = self.run_py("--env", self.FA + "=7", "--env", self.FA + "=7")   # same value twice
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        run_json = json.loads((run_dir / "run.json").read_text())
        self.assertEqual(run_json["runtime_env"], {self.FA: {"value": "7", "source": "arm"}, self.MAC: self.UNSET})
        self.assertEqual(self.env_by_binary(), {self.plain: [{self.FA: "7"}]})

    def test_run_py_refuses_an_invalid_inherited_value_unless_env_overrides_it(self):
        for key, value in ((self.FA, "off"), (self.FA, "150"), (self.MAC, "relative.json")):
            with self.subTest(key=key, value=value):
                p, run_dir = self.run_py(env={key: value})
                self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
                self.assertIn("inherited environment", p.stderr)
                self.assertFalse(run_dir.exists())
        p, run_dir = self.run_py("--env", self.FA + "=7", env={self.FA: "off"})   # --env wins, the bad value is not used
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(json.loads((run_dir / "run.json").read_text())["runtime_env"][self.FA],
                         {"value": "7", "source": "arm"})
        self.assertEqual(self.env_by_binary(), {self.plain: [{self.FA: "7"}]})

    def test_check_env_key_and_value_rules(self):
        import run
        self.assertEqual(run.parse_env_assignments([self.FA + "=7", self.MAC + "=" + self.schema_file()]),
                         {self.FA: "7", self.MAC: str(self.base / "schema.json")})
        for key in ("OCUDU_MUTATE_", "OCUDU_MUTATE_a", "XOCUDU_MUTATE_A", "OCUDU_MUTATE_A\n", "OCUDU_MUTATE_FA_RATIO\n",
                    "OCUDU_MUTATE_OTHER", "OCUDU_MUTATE_FA_RATI0", "LSAN_OPTIONS", "OCUDU_FUZZ_STATS_FILE", ""):
            with self.subTest(key=key), self.assertRaises(ValueError):
                run.check_env_key(key)
        for key in (self.FA, self.MAC):
            run.check_env_key(key)
        for value in ("0", "7", "50", "99", "100"):
            run.check_env_value(self.FA, value)
        run.check_env_value(self.MAC, self.schema_file())
        for value in ("", "\u0000", "\ud800", "off", "0.5", " 0", "101", "150", "-1", "00", "5\n", 5, None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                run.check_env_value(self.FA, value)

    def test_mac_schema_is_recorded_with_the_sha256_of_the_file(self):
        import hashlib
        schema = self.schema_file()
        digest = hashlib.sha256(Path(schema).read_bytes()).hexdigest()
        self.cfg["arm_env"] = {"field-aware": {self.MAC: schema}}
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        by_arm = {r["arm"]: r["runtime_env"] for r in index["runs"]}
        self.assertEqual(by_arm["field-aware"][self.MAC], {"value": schema, "source": "arm", "sha256": digest})
        self.assertEqual(by_arm["baseline"][self.MAC], self.UNSET)       # no sha256 key without a schema
        self.assertEqual(self.run_json_of(index["runs"][1])["runtime_env"][self.MAC]["sha256"], digest)
        p, run_dir = self.run_py(env={self.MAC: schema})                    # inherited schema: same record, other source
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(json.loads((run_dir / "run.json").read_text())["runtime_env"][self.MAC],
                         {"value": schema, "source": "inherited", "sha256": digest})

    def test_sanitizer_env_reaches_the_targets_unchanged_with_arm_env(self):
        self.cfg["arm_env"] = {"field-aware": {self.FA: "50"}}
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        expected = experiment.runner.triage.load_sanitizer_env()
        self.assertEqual(set(expected), {"ASAN_OPTIONS", "UBSAN_OPTIONS", "LSAN_OPTIONS"})
        lines = [json.loads(line) for line in self.env_log.read_text().splitlines()]
        self.assertEqual({name for name, _, _ in lines}, {self.plain, self.aware})
        for _, _, sanitizer in lines:                      # what the target process really saw (not only run.json)
            self.assertEqual(sanitizer, expected)
        for entry in index["runs"]:
            self.assertEqual(self.run_json_of(entry)["sanitizer_env"], expected)

    def test_env_is_the_same_in_every_segment_and_rep(self):
        self.cfg["reps"] = 2
        self.cfg["budget"] = {"seconds": 4}
        self.cfg["arm_env"] = {"field-aware": {self.FA: "50"}}
        p, _, index = self.experiment(env={"MOCK_CRASHES": "1"})          # every campaign restarts once: 2 segments
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.env_by_binary(), {self.plain: [{}] * 4, self.aware: [{self.FA: "50"}] * 4})
        self.assertEqual({r["max_segments"][self.plain if r["arm"] == "baseline" else self.aware]
                          for r in index["runs"]}, {2})
        self.assertEqual(len(index["runs"]), 4)
        for entry in index["runs"]:
            expected = {self.FA: {"value": "50", "source": "arm"} if entry["arm"] == "field-aware" else self.UNSET,
                        self.MAC: self.UNSET}
            self.assertEqual(entry["runtime_env"], expected)
            self.assertEqual(self.run_json_of(entry)["runtime_env"], expected)

    def test_passthrough_arm_needs_a_global_custom_mutator(self):
        self.elf_pair(aware_source=C_PLAIN)                        # "FA" binary without a mutator
        self.cfg = dict(self.cfg, reps=1, arms={"baseline": {"status": self.plain}, "passthrough": {"status": self.aware}},
                        arm_env={"passthrough": {self.FA: "0"}})
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertEqual(index["runs"], [])
        self.assertIn("passthrough arm binary %s does not define" % self.aware, index["error"])
        self.elf_pair()                                            # now with LLVMFuzzerCustomMutator
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["custom_mutator_checks"][self.aware], "ok: custom mutator present")

    def test_arm_name_semantics_of_the_fa_ratio_are_enforced(self):
        # passthrough must say "0" itself, otherwise it would run at the binary default 50
        for passthrough_env, text in (({}, "must set arm_env.passthrough"), ({self.MAC: self.schema_file()}, "must set"),
                                      ({self.FA: "50"}, "must set"), ({self.FA: "7"}, "must set")):
            with self.subTest(passthrough=passthrough_env):
                self.three_arms(passthrough_env)
                self.assert_refused_before_any_run(text)
        self.three_arms()
        del self.cfg["arm_env"]                                    # no arm_env at all
        self.assert_refused_before_any_run("must set arm_env.passthrough")
        # a field-aware arm with ratio 0 is a passthrough run under another name
        self.three_arms()
        self.cfg["arm_env"]["field-aware"] = {self.FA: "0"}
        self.assert_refused_before_any_run("passthrough run labelled field-aware")
        self.three_arms()
        self.assert_refused_before_any_run("would run with OCUDU_MUTATE_FA_RATIO=0 (inherited)",
                                           env={self.FA: "0"})
        self.cfg["arm_env"]["field-aware"] = {self.FA: "50"}     # an explicit arm value beats the inherited 0
        p, _, index = self.experiment(env={self.FA: "0"})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        by_arm = {r["arm"]: r["runtime_env"][self.FA] for r in index["runs"]}
        self.assertEqual(by_arm, {"baseline": {"value": "0", "source": "inherited"},
                                  "field-aware": {"value": "50", "source": "arm"},
                                  "passthrough": {"value": "0", "source": "arm"}})
        # the semantics also apply to arms that --arms leaves out
        self.three_arms({})
        self.assert_refused_before_any_run("must set arm_env.passthrough", "--arms", "baseline")

    def test_inherited_ratio_zero_only_matters_when_field_aware_is_selected(self):
        self.three_arms()
        self.assert_refused_before_any_run("(inherited)", env={self.FA: "0"})
        p, _, index = self.experiment("--arms", "baseline", "passthrough", env={self.FA: "0"})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual({r["arm"] for r in index["runs"]}, {"baseline", "passthrough"})
        self.assertEqual({r["arm"]: r["runtime_env"][self.FA] for r in index["runs"]},
                         {"baseline": {"value": "0", "source": "inherited"}, "passthrough": {"value": "0", "source": "arm"}})
        self.cfg["arm_env"]["field-aware"] = {self.FA: "0"}          # arm_env itself is checked for every config arm
        self.assert_refused_before_any_run("passthrough run labelled field-aware", "--arms", "baseline", "passthrough")

    def test_undecodable_inherited_bytes_are_recorded_escaped_instead_of_crashing(self):
        env = {"OCUDU_MUTATE_OTHER": "a\udcffb"}                      # what os.environ gives for the bytes 61 ff 62
        p, _, index = self.experiment(env=env)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["inherited_runtime_env"], {"OCUDU_MUTATE_OTHER": "a\\xffb"})
        self.assertIn("OCUDU_MUTATE_OTHER=a\\xffb", p.stderr)
        for entry in index["runs"]:
            self.assertEqual(entry["runtime_env"]["OCUDU_MUTATE_OTHER"], {"value": "a\\xffb", "source": "inherited"})
            self.assertEqual(self.run_json_of(entry)["runtime_env"]["OCUDU_MUTATE_OTHER"],
                             {"value": "a\\xffb", "source": "inherited"})
        p, run_dir = self.run_py(env=env)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(json.loads((run_dir / "run.json").read_text())["runtime_env"]["OCUDU_MUTATE_OTHER"],
                         {"value": "a\\xffb", "source": "inherited"})

    def test_undecodable_inherited_variable_names_are_recorded_escaped_instead_of_crashing(self):
        env = {"OCUDU_MUTATE_\udcff": "x"}                               # the name is the bytes "OCUDU_MUTATE_" + ff
        escaped = {"value": "x", "source": "inherited"}
        p, _, index = self.experiment(env=env)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["inherited_runtime_env"], {"OCUDU_MUTATE_\\xff": "x"})
        self.assertIn("OCUDU_MUTATE_\\xff=x", p.stderr)
        for entry in index["runs"]:
            self.assertEqual(entry["runtime_env"]["OCUDU_MUTATE_\\xff"], escaped)
            self.assertEqual(self.run_json_of(entry)["runtime_env"]["OCUDU_MUTATE_\\xff"], escaped)
        p, run_dir = self.run_py(env=env)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(json.loads((run_dir / "run.json").read_text())["runtime_env"]["OCUDU_MUTATE_\\xff"], escaped)

    def test_invalid_inherited_fa_ratio_is_refused_in_preflight(self):
        self.assert_refused_before_any_run("inherited environment", env={self.FA: "off"})
        self.assert_refused_before_any_run("inherited environment", env={self.MAC: "relative.json"})
        self.cfg["arm_env"] = {"baseline": {self.FA: "7"}, "field-aware": {self.FA: "50"}}   # every arm overrides it
        p, _, index = self.experiment(env={self.FA: "off"})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["inherited_runtime_env"], {self.FA: "off"})

    def test_arms_filter_validates_but_does_not_apply_the_excluded_arms_env(self):
        self.cfg["reps"] = 1
        self.cfg["arm_env"] = {"field-aware": {self.FA: 1}}
        self.assert_refused_before_any_run("must be a string", "--arms", "baseline")     # excluded arm's env is invalid
        self.cfg["arm_env"] = {"field-aware": {"ASAN_OPTIONS": "x"}}
        self.assert_refused_before_any_run("ASAN_OPTIONS", "--arms", "baseline")
        self.cfg["arm_env"] = {"field-aware": {self.FA: "50"}}
        p, _, index = self.experiment("--arms", "baseline")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual({r["arm"] for r in index["runs"]}, {"baseline"})
        self.assertEqual(index["arm_env"], self.cfg["arm_env"])      # recorded as configured, not as applied
        self.assertEqual(self.env_by_binary(), {self.plain: [{}]})
        self.assertEqual(index["runs"][0]["runtime_env"][self.FA], self.UNSET)


if __name__ == "__main__":
    unittest.main()
