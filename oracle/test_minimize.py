"""oracle/minimize.py with a mock libFuzzer binary (no OCUDU build needed)."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ORACLE = Path(__file__).resolve().parent
sys.path.insert(0, str(ORACLE))
import minimize  # noqa: E402

# Repro mode (last argument = input file): the first byte selects the behaviour; an 'X' anywhere changes the top frame
# (= a different bug); "CF" crashes only on every third call (flaky). Minimize mode (-minimize_crash=1): MOCK_MIN decides
# what is written to -exact_artifact_path and which libFuzzer messages are printed (the real strings, see strings of
# libclang_rt.fuzzer: "caused a crash", "failed to minimize beyond", "mismatch in dedup tokens").
MOCK = r"""#!/usr/bin/env python3
import os, subprocess, sys, time
args = sys.argv[1:]
if os.environ.get("MOCK_ARGS"):
    open(os.environ["MOCK_ARGS"], "a").write(" ".join(args) + "\n")
data = open(args[-1], "rb").read()
if any(a == "-minimize_crash=1" for a in args):
    path = next(a.split("=", 1)[1] for a in args if a.startswith("-exact_artifact_path="))
    mode = os.environ.get("MOCK_MIN", "shrink")
    if mode == "notcrash":    # real libFuzzer 18: these lines and exit code 1
        print("CRASH_MIN: minimizing crash input: '%s' (%d bytes)" % (args[-1], len(data)))
        print("ERROR: the input %s did not crash" % args[-1])
        sys.exit(1)
    if mode == "badflag":     # e.g. a missing input: exit 1 but no "did not crash"
        print('ERROR: The required directory "%s" does not exist' % args[-1])
        sys.exit(1)
    if mode == "exit3":
        sys.exit(3)
    if mode == "killed":
        os.kill(os.getpid(), 9)
    print("CRASH_MIN: '%s' (%d bytes) caused a crash. Will try to minimize it further" % (args[-1], len(data)))
    if mode == "shrink":
        open(path, "wb").write(data[:2])
    elif mode == "same-size":
        open(path, "wb").write(data)
    elif mode == "slip":
        open(path, "wb").write(b"CX")
    elif mode == "flaky":
        open(path, "wb").write(b"CF")
    elif mode == "none":
        print("CRASH_MIN: failed to minimize beyond %s (%d bytes), exiting" % (args[-1], len(data)))
    elif mode == "dedup":
        print("CRASH_MIN: mismatch in dedup tokens (looks like a different bug). Won't minimize further")
    elif mode == "hang-after-shrink":    # a shorter candidate is on disk when the deadline expires
        open(path, "wb").write(data[:2])
        time.sleep(60)
    elif mode == "hang":      # a step child that also hangs: it must die with the process group
        child = subprocess.Popen(["sleep", "60"])
        open(os.environ["MOCK_PIDFILE"], "w").write(str(child.pid))
        time.sleep(60)
    sys.exit(0)

def report(top):
    print("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2 bp 0x3 sp 0x4")
    print("READ of size 1 at 0x1 thread T0")
    print(top)
    print("    #2 0x3 in LLVMFuzzerTestOneInput /src/h.cpp:7:1")
    print("SUMMARY: AddressSanitizer: heap-buffer-overflow /src/p.cpp:1:1 in f")
    sys.exit(86)

first = data[:1]
if data == b"CF":
    counter = os.environ["MOCK_COUNTER"]
    n = int(open(counter).read()) + 1 if os.path.exists(counter) else 1
    open(counter, "w").write(str(n))
    if n % 3 == 1:
        report("    #0 0x1 in parser_a /src/p.cpp:10:1\n    #1 0x2 in outer /src/p.cpp:20:1")
    sys.exit(0)
if first == b"C":
    report("    #0 0x1 in %s /src/p.cpp:10:1\n    #1 0x2 in outer /src/p.cpp:20:1" %
           ("parser_b" if b"X" in data else "parser_a"))
if first == b"K":   # matches oracle/known_signatures.json MAC-LBSR-A
    report("    #0 0x1 in ocudu::byte_buffer_reader::operator*() /x/byte_buffer.h:481:5\n"
           "    #1 0x2 in ocudu::decode_lbsr(int) /x/ul_bsr.cpp:89:3")
if first == b"T":
    print("==1== ERROR: libFuzzer: timeout after 11 seconds")
    print("SUMMARY: libFuzzer: timeout")
    sys.exit(70)
if first == b"S":   # crash without any stack
    print("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1")
    sys.exit(86)
sys.exit(0)
"""


class MinimizeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.binary = self.base / "mock_fuzzer"
        self.binary.write_text(MOCK)
        self.binary.chmod(0o755)
        self.env = {"MOCK_ARGS": str(self.base / "args.log"), "MOCK_COUNTER": str(self.base / "counter"),
                    "MOCK_PIDFILE": str(self.base / "pid")}
        for key, value in self.env.items():
            os.environ[key] = value
            self.addCleanup(os.environ.pop, key, None)

    def make_input(self, content, name="crash"):
        path = self.base / name
        path.write_bytes(content)
        return path

    def run_min(self, content, mode="shrink", **kw):
        os.environ["MOCK_MIN"] = mode
        self.addCleanup(os.environ.pop, "MOCK_MIN", None)
        return minimize.minimize(self.binary, self.make_input(content), self.base / "out" / "min.bin",
                                 max_total_time=kw.pop("max_total_time", 5), grace=kw.pop("grace", 1), **kw)

    def test_minimized_when_the_shorter_input_has_the_same_stack_hash_three_times(self):
        r = self.run_min(b"CCCCCCCC")
        self.assertEqual(r["status"], "minimized")
        self.assertEqual(r["repro"], "3/3")
        self.assertEqual((r["size"], r["minimized_size"]), (8, 2))
        self.assertEqual((self.base / "out/min.bin").read_bytes(), b"CC")
        self.assertEqual(r["minimized_sha1"], hashlib.sha1(b"CC").hexdigest())
        self.assertEqual(r["stack_hash"], minimize.triage.repro(str(self.binary), str(self.base / "out/min.bin"))[0]["stack_hash"])
        self.assertEqual(r["kind"], "asan:heap-buffer-overflow")
        self.assertTrue(Path(r["libfuzzer_log"]).exists())

    def test_minimizer_seed_is_passed_and_recorded(self):
        r = self.run_min(b"CCCCCC", seed=123)
        self.assertEqual(r["seed"], 123)
        self.assertIn("-seed=123", (self.base / "args.log").read_text())
        self.assertEqual(self.run_min(b"CCCCCC")["seed"], minimize.DEFAULT_SEED)

    def test_slipped_when_the_candidate_never_reproduces_the_hash(self):
        r = self.run_min(b"CCCCCC", mode="slip")                  # candidate crashes in parser_b: another bug
        self.assertEqual((r["status"], r["repro"]), ("slipped", "0/3"))
        self.assertEqual((self.base / "out/min.bin").read_bytes(), b"CCCCCC")
        self.assertEqual((self.base / "out/min.bin.slipped").read_bytes(), b"CX")

    def test_flaky_when_the_candidate_reproduces_only_some_of_the_time(self):
        r = self.run_min(b"CCCCCC", mode="flaky")                  # crashes on calls 1 of 3
        self.assertEqual((r["status"], r["repro"]), ("flaky", "1/3"))
        self.assertEqual((self.base / "out/min.bin").read_bytes(), b"CCCCCC")           # original kept
        self.assertEqual((self.base / "out/min.bin.flaky").read_bytes(), b"CF")
        self.assertFalse((self.base / "out/min.bin.slipped").exists())

    def test_libfuzzer_messages_decide_the_status_and_reason(self):
        cases = {"none": ("already_minimal", "no_shorter_input"),
                 "same-size": ("already_minimal", "no_candidate"),
                 "dedup": ("stopped_dedup_mismatch", "dedup tokens"),
                 "notcrash": ("original_not_crashing", "did not crash"),
                 "badflag": ("minimizer_error", "exit 1"),          # exit 1 without the "did not crash" message
                 "exit3": ("minimizer_error", "exit 3"),
                 "killed": ("minimizer_error", "exit -9")}
        for mode, (status, reason) in cases.items():
            with self.subTest(mode=mode):
                r = self.run_min(b"CCCC", mode=mode)
                self.assertEqual(r["status"], status)
                self.assertIn(reason, r["reason"])
                self.assertEqual((self.base / "out/min.bin").read_bytes(), b"CCCC")
                self.assertFalse((self.base / "out/min.bin.candidate").exists())

    def test_outer_deadline_kills_the_whole_process_group(self):
        started = time.monotonic()
        r = self.run_min(b"CCCC", mode="hang", max_total_time=1, max_steps=1, grace=1)    # deadline 1 x 1 + 1 = 2 s
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(r["libfuzzer_exit"], "timeout")
        self.assertEqual(r["status"], "minimizer_timeout")                  # not "already_minimal"
        self.assertIn("killed at the overall deadline", r["reason"])
        self.assertEqual((self.base / "out/min.bin").read_bytes(), b"CCCC")
        pid = int((self.base / "pid").read_text())                 # the grandchild started by the mock
        for _ in range(50):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            os.kill(pid, 9)
            self.fail("the step child survived the deadline")

    def test_deadline_with_a_shorter_candidate_already_written_is_still_verified(self):
        r = self.run_min(b"CCCCCC", mode="hang-after-shrink", max_total_time=1, max_steps=1, grace=1)
        self.assertEqual(r["libfuzzer_exit"], "timeout")
        self.assertEqual((r["status"], r["repro"]), ("minimized", "3/3"))
        self.assertEqual((self.base / "out/min.bin").read_bytes(), b"CC")

    def test_invalid_arguments_are_refused_before_anything_runs(self):
        source = self.make_input(b"CCCC")
        out = self.base / "o.bin"
        for kwargs, text in (({"max_total_time": 0}, "--max-total-time"), ({"max_steps": 0}, "--max-steps"),
                             ({"runs": 0}, "--runs")):
            with self.subTest(kwargs=kwargs):
                with self.assertRaisesRegex(ValueError, text):
                    minimize.minimize(self.binary, source, out, **kwargs)
        with self.assertRaisesRegex(ValueError, "--out must differ"):
            minimize.minimize(self.binary, source, source)
        with self.assertRaisesRegex(ValueError, "input not found"):
            minimize.minimize(self.binary, self.base / "nope", out)
        self.assertEqual(source.read_bytes(), b"CCCC")
        self.assertFalse(out.exists())
        p = subprocess.run([sys.executable, str(ORACLE / "triage.py"), "minimize", "--binary", str(self.binary),
                            "--input", str(source), "--out", str(source)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn("ERROR: --out must differ", p.stderr)

    def test_results_of_a_previous_run_are_cleaned_up(self):
        out = self.base / "out"
        out.mkdir()
        for suffix in (".slipped", ".flaky", ".candidate"):
            (out / ("min.bin" + suffix)).write_bytes(b"stale")
        r = self.run_min(b"CCCCCC")                                     # a clean "minimized" run
        self.assertEqual(r["status"], "minimized")
        self.assertEqual(sorted(p.name for p in out.iterdir() if p.name.startswith("min.bin") and p.suffix != ".log"),
                         ["min.bin"])

    def test_overall_deadline_scales_with_the_step_limit(self):
        # per-step time x max steps + grace: libFuzzer repeats steps, so a per-step limit alone is not a bound
        os.environ["MOCK_MIN"] = "shrink"
        self.addCleanup(os.environ.pop, "MOCK_MIN", None)
        seen = []
        real = minimize.run_libfuzzer_minimizer
        minimize.run_libfuzzer_minimizer = lambda *a, **k: (seen.append(a[5]), real(*a, **k))[1]
        self.addCleanup(setattr, minimize, "run_libfuzzer_minimizer", real)
        minimize.minimize(self.binary, self.make_input(b"CCCC"), self.base / "o1.bin", max_total_time=7, max_steps=4,
                          grace=3)
        self.assertEqual(seen, [7 * 4 + 3])

    def test_input_that_does_not_crash_is_not_reproduced(self):
        r = self.run_min(b"NNNN")
        self.assertEqual(r["status"], "not_reproduced")
        self.assertFalse((self.base / "out/min.bin").exists())

    def test_slow_classes_and_known_findings_are_skipped_unless_asked(self):
        self.assertEqual(self.run_min(b"TTTT")["status"], "skipped_slow")
        known = self.run_min(b"KKKKKK")
        self.assertEqual((known["status"], known["known"]), ("skipped_known", "MAC-LBSR-A"))
        # with the flag the finding is processed (the mock shrinks to b"KK", still the same known stack)
        self.assertEqual(self.run_min(b"KKKKKK", include_known=True)["status"], "minimized")
        # --include-slow lets a timeout through the gate; this mock prints no stack for it, so it ends as stackless
        self.assertEqual(self.run_min(b"TTTT", include_slow=True)["status"], "stackless")

    def test_stackless_finding_is_kept_as_is(self):
        r = self.run_min(b"SSSS")
        self.assertEqual(r["status"], "stackless")
        self.assertEqual((self.base / "out/min.bin").read_bytes(), b"SSSS")

    def test_custom_mutator_binaries_are_flagged(self):
        compiler = shutil.which("cc") or shutil.which("clang-18")
        if not compiler or not shutil.which("nm"):
            self.skipTest("C compiler and nm required")
        plain = '#include <stdio.h>\nint main(void){return 0;}\n'
        aware = '#include <stddef.h>\nsize_t LLVMFuzzerCustomMutator(unsigned char*d,size_t n,size_t m,unsigned s){return n;}\n' + plain
        for name, src, expected in (("plain", plain, False), ("aware", aware, True)):
            (self.base / (name + ".c")).write_text(src)
            subprocess.run([compiler, str(self.base / (name + ".c")), "-o", str(self.base / name)], check=True)
            self.assertIs(minimize.has_custom_mutator(self.base / name), expected)
        self.assertIsNone(minimize.has_custom_mutator(self.binary))           # a script is not ELF
        self.assertIs(self.run_min(b"CCCC")["custom_mutator"], None)

    def make_run(self, summary_hash="h1"):
        run = self.base / "run"
        build = self.base / "build"
        (build / "harnesses").mkdir(parents=True)
        (build / "harnesses/manifest.tsv").write_text("name\tlayer\tpath\nmock_fuzzer\trlc\t%s\n" % self.binary)
        artifacts = run / "mock_fuzzer/artifacts"
        artifacts.mkdir(parents=True)
        files = {"crash-a": b"CCCCCC", "crash-k": b"KKKKKK"}
        for name, data in files.items():
            (artifacts / name).write_bytes(data)
        (run / "run.json").write_text(json.dumps({"args": {"build_dir": str(build)}}))
        summary = [{"target": "mock_fuzzer", "findings": [
            {"stack_hash": summary_hash, "first_artifact": "mock_fuzzer/artifacts/crash-a"},
            {"stack_hash": "h2", "first_artifact": "mock_fuzzer/artifacts/crash-k"},
            {"stack_hash": "h3", "first_artifact": None},
            {"stack_hash": "h4", "first_artifact": "mock_fuzzer/artifacts/gone"}]}]
        (run / "summary.json").write_text(json.dumps(summary))
        return run, artifacts, files

    def test_minimize_run_uses_the_run_json_build_dir_and_never_writes_into_artifacts(self):
        run, artifacts, files = self.make_run()
        results = minimize.minimize_run(run, None, max_total_time=5, max_steps=1)   # no build dir given
        self.assertEqual([r["status"] for r in results], ["minimized", "skipped_known", "no_artifact", "artifact_missing"])
        self.assertEqual(results[0]["build_dir"], str(self.base / "build"))
        sha = hashlib.sha1(files["crash-a"]).hexdigest()
        self.assertEqual((run / "mock_fuzzer/minimized" / (sha + ".bin")).read_bytes(), b"CC")
        self.assertEqual(json.loads((run / "mock_fuzzer/minimized" / (sha + ".json")).read_text())["status"], "minimized")
        self.assertEqual(sorted(p.name for p in artifacts.iterdir()), ["crash-a", "crash-k"])   # artifacts/ untouched
        self.assertEqual((artifacts / "crash-a").read_bytes(), files["crash-a"])

    def test_minimize_run_records_the_finding_hash_and_warns_on_a_mismatch(self):
        run, _, _ = self.make_run(summary_hash="deadbeefdeadbeef")      # summary.json says another hash than the re-run
        result = minimize.minimize_run(run, None, max_total_time=5, max_steps=1)[0]
        self.assertEqual(result["finding_stack_hash"], "deadbeefdeadbeef")
        self.assertTrue(any(w.startswith("stack_hash_mismatch") for w in result["warnings"]))
        stored = json.loads(next((run / "mock_fuzzer/minimized").glob("*.json")).read_text())
        self.assertEqual(stored["finding_stack_hash"], "deadbeefdeadbeef")

    def test_relative_build_dir_from_run_json_is_resolved_against_the_repository_root(self):
        run, _, _ = self.make_run()
        root = self.base / "reporoot"
        (root / "relbuild/harnesses").mkdir(parents=True)
        (root / "relbuild/harnesses/manifest.tsv").write_text("name\tlayer\tpath\nmock_fuzzer\trlc\t%s\n" % self.binary)
        (run / "run.json").write_text(json.dumps({"args": {"build_dir": "relbuild"}}))
        old_root = minimize.REPO_ROOT
        minimize.REPO_ROOT = root
        self.addCleanup(setattr, minimize, "REPO_ROOT", old_root)
        results = minimize.minimize_run(run, None, max_total_time=5, max_steps=1)       # cwd is not the repo root
        self.assertEqual(results[0]["status"], "minimized")
        self.assertEqual(results[0]["build_dir"], str(root / "relbuild"))

    def test_missing_build_dir_gives_a_clear_error(self):
        run, _, _ = self.make_run()
        (run / "run.json").write_text(json.dumps({"args": {"build_dir": "no/such/build"}}))
        with self.assertRaisesRegex(ValueError, "no harnesses/manifest.tsv under build dir .*no/such/build.*pass --build-dir"):
            minimize.minimize_run(run, None)

    def test_dedup_token_option_only_touches_asan_options(self):
        with_tokens = minimize.minimizer_env(3)["ASAN_OPTIONS"]
        without = minimize.minimizer_env(0)["ASAN_OPTIONS"]
        self.assertTrue(with_tokens.endswith(":dedup_token_length=3"))
        self.assertEqual(with_tokens[:-len(":dedup_token_length=3")], without)
        self.assertIn("exitcode=86", without)                                  # oracle/sanitizer.env still applies

    def test_triage_cli_exposes_minimize_and_keeps_the_old_commands(self):
        crash = self.make_input(b"CCCCCC")
        p = subprocess.run([sys.executable, str(ORACLE / "triage.py"), "minimize", "--binary", str(self.binary),
                            "--input", str(crash), "--out", str(self.base / "cli.bin"), "--max-total-time", "5",
                            "--max-steps", "1", "--seed", "9"], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        out = json.loads(p.stdout)
        self.assertEqual((out["status"], out["seed"]), ("minimized", 9))
        p = subprocess.run([sys.executable, str(ORACLE / "triage.py"), "repro", "--binary", str(self.binary),
                            "--input", str(crash)], capture_output=True, text=True, timeout=60)
        self.assertEqual(json.loads(p.stdout)["class"], "sanitizer")


if __name__ == "__main__":
    unittest.main()
