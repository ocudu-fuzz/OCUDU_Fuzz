"""Oracle classification regression tests (contract §3, §3.1); no OCUDU build required.

Fixtures are cut from real r1_contract_probe logs (build/fuzz, 2026-10-23). The "cut" variants reproduce what
R2 observed on WSL2 (PR #32): the report stops after the header line, the runner kills the process -> exit 124.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import triage  # noqa: E402

PROBE = "/root/OCUDU_Fuzz/harness/common/contract_probe/contract_probe.cpp"
BIN = "(/root/OCUDU_Fuzz/build/fuzz/harnesses/r1_contract_probe+0x4fc74) (BuildId: a6e1)"
START = ("INFO: Running with entropic power schedule (0xFF, 100).\nINFO: Seed: 3841851584\n"
         "build/fuzz/harnesses/r1_contract_probe: Running 1 inputs 1 time(s) each.\nRunning: /tmp/in\n")

ASAN_HEAD = ("=================================================================\n"
             "==786==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x502000000058 at pc 0x570d0ba38e70 "
             "bp 0x7ffc4da769d0 sp 0x7ffc4da769c8\n"
             "READ of size 1 at 0x502000000058 thread T0\n")
ASAN_FRAME0 = "    #0 0x570d0ba38e6f in (anonymous namespace)::heap_overflow() %s:22:16\n" % PROBE
ASAN_FRAME1 = "    #1 0x570d0ba389b4 in LLVMFuzzerTestOneInput %s:78:7\n" % PROBE
ASAN_REST = ("    #2 0x570d0b943c74 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) %s\n"
             "    #5 0x570d0b95d016 in main %s\n\n"
             "0x502000000058 is located 0 bytes after 8-byte region [0x502000000050,0x502000000058)\n"
             "allocated by thread T0 here:\n"
             "    #0 0x570d0ba363a1 in operator new(unsigned long) %s\n"
             "    #7 0x570d0ba38cea in (anonymous namespace)::heap_overflow() %s:21:24\n\n"
             "SUMMARY: AddressSanitizer: heap-buffer-overflow %s:22:16 in (anonymous namespace)::heap_overflow()\n"
             "==786==ABORTING\n" % (BIN, BIN, BIN, PROBE, PROBE))
ASAN_FULL = START + ASAN_HEAD + ASAN_FRAME0 + ASAN_FRAME1 + ASAN_REST

UBSAN_HEAD = ("%s:35:22: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'\n"
              % PROBE)
UBSAN_FULL = (START + UBSAN_HEAD +
              "    #0 0x61790ffbd2dd in (anonymous namespace)::signed_overflow() %s:35:22\n"
              "    #1 0x61790ffbc9e4 in LLVMFuzzerTestOneInput %s:84:7\n\n"
              "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior %s:35:22 \n" % (PROBE, PROBE, PROBE))

# Header lines as printed by the probe modes X, L, E, T, M (contract §3 table).
CUT_HEADERS = {
    "X": ("==802==ERROR: AddressSanitizer: ABRT on unknown address 0x000000000322 (pc 0x7495 bp 0x7fff sp 0x7fff T0)\n",
          "abort", "asan:abrt"),
    "S": ("==790==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x55 bp 0x7f sp 0x7f T0)\n",
          "sanitizer", "asan:segv"),
    "F": ("==788==ERROR: AddressSanitizer: heap-use-after-free on address 0x5020 at pc 0x55 bp 0x7f sp 0x7f\n",
          "sanitizer", "asan:heap-use-after-free"),
    "L": ("\n=================================================================\n"
          "==806==ERROR: LeakSanitizer: detected memory leaks\n\n", "leak", "lsan:leak"),
    "E": ("==811== ERROR: libFuzzer: fuzz target exited\n", "target_exited", "libfuzzer:fuzz-target-exited"),
    "T": ("ALARM: working on the last Unit for 11 seconds\n       and the timeout value is 10 (use -timeout=N to change)\n"
          "==815== ERROR: libFuzzer: timeout after 11 seconds\n", "timeout", "libfuzzer:timeout"),
    "M": ("==831== ERROR: libFuzzer: out-of-memory (malloc(4294967296))\n", "oom", "libfuzzer:out-of-memory"),
    "D": ("==840== ERROR: AddressSanitizer: attempting double-free on 0x5020 in thread T0:\n", "sanitizer",
          "asan:double-free"),
}

PROGRESS = ("#2\tINITED cov: 12 ft: 13 corp: 1/1b exec/s: 0 rss: 30Mb\n"
            "#1024\tpulse  cov: 12 ft: 13 corp: 1/1b lim: 4 exec/s: 512 rss: 31Mb\n")


def salvaged(result):
    return [w for w in result["warnings"] if w.startswith(triage.SALVAGE_WARNING)]


class CompleteReportTests(unittest.TestCase):
    """Existing behaviour must not change (kind_of refactor, exit-code table)."""

    def test_asan_exit_86(self):
        r = triage.triage(86, ASAN_FULL, known=[])
        self.assertEqual((r["class"], r["kind"]), ("sanitizer", "asan:heap-buffer-overflow"))
        self.assertEqual(r["frames"], ["(anonymous namespace)::heap_overflow@contract_probe.cpp:22"])
        self.assertIsNotNone(r["stack_hash"])
        self.assertEqual(r["warnings"], [])

    def test_ubsan_exit_86(self):
        r = triage.triage(86, UBSAN_FULL, known=[])
        self.assertEqual((r["class"], r["kind"]), ("sanitizer", "ubsan:signed-integer-overflow"))

    def test_raw_run_without_sanitizer_env(self):
        # Default sanitizer exitcode 1 (sanitizer.env not applied): unchanged contract_violation path.
        r = triage.triage(1, ASAN_FULL, known=[])
        self.assertEqual(r["class"], "sanitizer")
        self.assertTrue(r["warnings"][0].startswith("contract_violation"))
        self.assertEqual(salvaged(r), [])


class WallTimeoutSalvageTests(unittest.TestCase):
    """Contract §3.1: exit 124 (or -9/137) with a report header in the log."""

    def test_asan_cut_before_stack(self):
        r = triage.triage(124, START + ASAN_HEAD, known=[])
        self.assertEqual(r["exit_code"], 124)
        self.assertEqual((r["class"], r["kind"]), ("sanitizer", "asan:heap-buffer-overflow"))
        self.assertEqual(r["frames"], [])
        self.assertIsNone(r["stack_hash"])          # stackless finding: dedup by kind (runner/metrics.md)
        self.assertEqual(len(salvaged(r)), 1)
        self.assertIn("heap-buffer-overflow on address", salvaged(r)[0])

    def test_half_written_last_line_is_ignored(self):
        r = triage.triage(124, START + ASAN_HEAD + "    #0 0x570d0ba38e6f in (anonymous namespace)::heap_ov", known=[])
        self.assertEqual(r["frames"], [])
        self.assertIsNone(r["stack_hash"])
        # a half-written header line is not a report header
        r = triage.triage(124, START + "==786==ERROR: AddressSanitizer: heap-buf", known=[])
        self.assertEqual(r["class"], "wall_timeout")

    def test_partial_stack_gets_no_hash(self):
        r = triage.triage(124, START + ASAN_HEAD + ASAN_FRAME0, known=[])
        self.assertEqual(r["frames"], ["(anonymous namespace)::heap_overflow@contract_probe.cpp:22"])
        self.assertIsNone(r["stack_hash"])

    def test_stack_up_to_harness_matches_complete_report(self):
        full = triage.triage(86, ASAN_FULL, known=[])
        cut = triage.triage(124, START + ASAN_HEAD + ASAN_FRAME0 + ASAN_FRAME1, known=[])
        self.assertEqual((cut["class"], cut["kind"], cut["frames"]), (full["class"], full["kind"], full["frames"]))
        self.assertEqual(cut["stack_hash"], full["stack_hash"])

    def test_complete_report_then_hang(self):
        # Report finished (SUMMARY printed) but the process hung on exit: same hash as exit 86.
        full = triage.triage(86, ASAN_FULL, known=[])
        r = triage.triage(124, ASAN_FULL, known=[])
        self.assertEqual((r["class"], r["kind"], r["stack_hash"]), (full["class"], full["kind"], full["stack_hash"]))
        self.assertEqual(len(salvaged(r)), 1)

    def test_ubsan_cut(self):
        r = triage.triage(124, START + UBSAN_HEAD, known=[])
        self.assertEqual((r["class"], r["kind"]), ("sanitizer", "ubsan:signed-integer-overflow"))
        self.assertEqual(r["kind"], triage.triage(86, UBSAN_FULL, known=[])["kind"])

    def test_probe_modes_cut_after_header(self):
        for mode, (header, cls, kind) in CUT_HEADERS.items():
            with self.subTest(mode=mode):
                r = triage.triage(124, START + header, known=[])
                self.assertEqual((r["class"], r["kind"]), (cls, kind))
                self.assertEqual(len(salvaged(r)), 1)

    def test_killed_by_signal_codes(self):
        for code in (-9, 137):
            r = triage.triage(code, START + ASAN_HEAD, known=[])
            self.assertEqual(r["class"], "sanitizer")
            self.assertIn("exit %d" % code, salvaged(r)[0])

    def test_known_signature_still_matches_on_cut_stack(self):
        known = [{"id": "PROBE-A", "frames_all": ["(anonymous namespace)::heap_overflow@contract_probe.cpp"]}]
        r = triage.triage(124, START + ASAN_HEAD + ASAN_FRAME0, known=known)
        self.assertEqual(r["known"], "PROBE-A")


    def test_three_frames_without_harness_frame_give_the_complete_hash(self):
        frames = ("    #0 0x1 in ns::a() /src/a.cpp:1:1\n    #1 0x2 in ns::b() /src/b.cpp:2:1\n"
                  "    #2 0x3 in ns::c() /src/c.cpp:3:1\n")
        full = triage.triage(86, START + ASAN_HEAD + frames + "    #3 0x4 in LLVMFuzzerTestOneInput /src/h.cpp:9:1\n\n"
                             "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/a.cpp:1:1 in ns::a()\n", known=[])
        cut = triage.triage(124, START + ASAN_HEAD + frames, known=[])
        self.assertEqual(len(cut["frames"]), triage.STACK_DEPTH)
        self.assertIsNotNone(cut["stack_hash"])
        self.assertEqual(cut["stack_hash"], full["stack_hash"])

    def test_first_header_wins(self):
        log = START + ASAN_HEAD + CUT_HEADERS["T"][0]
        r = triage.triage(124, log, known=[])
        self.assertEqual((r["class"], r["kind"]), ("sanitizer", "asan:heap-buffer-overflow"))

    def test_other_exit_codes_are_not_salvaged(self):
        for code, cls in ((70, "timeout"), (71, "oom"), (77, "libfuzzer"), (86, "sanitizer")):
            with self.subTest(code=code):
                r = triage.triage(code, START + ASAN_HEAD, known=[])
                self.assertEqual(r["class"], cls)
                self.assertEqual(salvaged(r), [])

    def test_asan_allocator_headers_map_to_summary_kinds(self):
        cases = {
            "calloc parameters overflow: count * size (-1 * 1) cannot be represented in type size_t": "calloc-overflow",
            "reallocarray parameters overflow: count * size (2 * -1) cannot be represented": "reallocarray-overflow",
            "pvalloc parameters overflow: size 0xffffffffffffffff rounded up to system page size": "pvalloc-overflow",
            "invalid allocation alignment: 3, alignment must be a power of two": "invalid-allocation-alignment",
            "invalid alignment requested in aligned_alloc: 3, alignment must be": "invalid-aligned-alloc-alignment",
            "invalid alignment requested in posix_memalign: 3, alignment must be": "invalid-posix-memalign-alignment",
            "attempting to call malloc_usable_size() for pointer which is not owned: 0x1": "bad-malloc-usable-size",
            "requested allocation size 0x10000000000 exceeds maximum supported size of 0x10000000000":
                "allocation-size-too-big",
            "allocator is out of memory trying to allocate 0x1000 bytes": "out-of-memory",
            "specified RSS limit exceeded, currently set to soft_rss_limit_mb=10": "rss-limit-exceeded",
            "attempting free on address which was not malloc()-ed: 0x1 in thread T0": "bad-free",
            "stack-buffer-overflow on address 0x1 at pc 0x2 bp 0x3 sp 0x4": "stack-buffer-overflow",
        }
        for header, kind in cases.items():
            with self.subTest(kind=kind):
                r = triage.triage(124, START + "==9==ERROR: AddressSanitizer: %s\n" % header, known=[])
                self.assertEqual(r["kind"], "asan:" + kind)


    def test_summary_of_another_tool_does_not_replace_the_selected_header(self):
        log = START + ASAN_HEAD + "SUMMARY: libFuzzer: timeout\n"
        r = triage.triage(124, log, known=[])
        self.assertEqual((r["class"], r["kind"]), ("sanitizer", "asan:heap-buffer-overflow"))
        log = START + CUT_HEADERS["T"][0] + "SUMMARY: AddressSanitizer: heap-buffer-overflow /x.cpp:1 in f()\n"
        r = triage.triage(124, log, known=[])
        self.assertEqual((r["class"], r["kind"]), ("timeout", "libfuzzer:timeout"))

    def test_same_tool_summary_is_used_after_the_header(self):
        # header says 'heap-buffer-overflow', the later ASan SUMMARY refines nothing but must agree
        log = START + ASAN_HEAD + "SUMMARY: AddressSanitizer: heap-buffer-overflow /x.cpp:1 in f()\n"
        self.assertEqual(triage.triage(124, log, known=[])["kind"], "asan:heap-buffer-overflow")
        leak = START + CUT_HEADERS["L"][0] + "SUMMARY: AddressSanitizer: 64 byte(s) leaked in 1 allocation(s).\n"
        r = triage.triage(124, leak, known=[])
        self.assertEqual((r["class"], r["kind"]), ("leak", "lsan:leak"))

    def test_libfuzzer_const_input_header_matches_its_summary_kind(self):
        # real libFuzzer 18: "ERROR: libFuzzer: fuzz target overwrites its const input" / "SUMMARY: libFuzzer: overwrites-const-input"
        header = "==14497== ERROR: libFuzzer: fuzz target overwrites its const input\n"
        full = triage.triage(77, START + header + "SUMMARY: libFuzzer: overwrites-const-input\n", known=[])
        cut = triage.triage(124, START + header, known=[])
        self.assertEqual(full["kind"], "libfuzzer:overwrites-const-input")
        self.assertEqual((cut["class"], cut["kind"]), ("libfuzzer", full["kind"]))


class TrueTimeoutTests(unittest.TestCase):
    """No report header -> stays wall_timeout (no misclassification)."""

    def test_hang_without_report(self):
        for code in (124, -9, 137):
            r = triage.triage(code, START + PROGRESS, known=[])
            self.assertEqual(r["class"], "wall_timeout")
            self.assertIsNone(r["kind"])
            self.assertIsNone(r["stack_hash"])
            self.assertEqual(r["warnings"], [])

    def test_empty_log(self):
        r = triage.triage(124, "", known=[])
        self.assertEqual(r["class"], "wall_timeout")

    def test_warning_text_is_not_a_header(self):
        log = START + "WARNING: AddressSanitizer failed to allocate 0x1000 bytes\n" + PROGRESS
        self.assertEqual(triage.triage(124, log, known=[])["class"], "wall_timeout")

    def test_signature_words_inside_ordinary_lines_are_not_headers(self):
        for line in ("INFO: harness note: runtime error: none\n",
                     "INFO: parse at off:12: runtime error: x\n",
                     "WARNING: reading file a b:3: runtime error: y\n",
                     "    value runtime error: 3\n",
                     "#1024 pulse runtime error: x\n",
                     "seed file contains ==1==ERROR: AddressSanitizer: heap-buffer-overflow\n",
                     "INFO: ERROR: libFuzzer: timeout after 1 seconds (quoted)\n"):
            with self.subTest(line=line):
                r = triage.triage(124, START + line + PROGRESS, known=[])
                self.assertEqual(r["class"], "wall_timeout")
                self.assertEqual(r["warnings"], [])

    def test_ubsan_location_forms(self):
        for prefix in ("/src/x.cpp:3:7", "/src/x.cpp:3", "<unknown>", "(libfoo.so+0x1234)",
                       "/home/user name/my src/x.cpp:3:7", "src/x.cpp:3:7", "./x.cpp:3", "../lib/x.cpp:30:2",
                       "C:/proj/x.cpp:3:7"):
            with self.subTest(prefix=prefix):
                r = triage.triage(124, START + "%s: runtime error: signed integer overflow: 1 + 2\n" % prefix, known=[])
                self.assertEqual(r["kind"], "ubsan:signed-integer-overflow")


class FinalExecs(unittest.TestCase):
    """final_execs() tells the exact libFuzzer count apart from the last-status-line fallback of parse_stats()."""

    STATUS = "#64\tpulse  cov: 10 ft: 12 corp: 3/9b lim: 4 exec/s: 32 rss: 30Mb\n"

    def test_final_stats_give_the_count(self):
        log = START + self.STATUS + "stat::number_of_executed_units: 100\nstat::average_exec_per_sec:     50\n"
        self.assertEqual(triage.final_execs(log), 100)
        self.assertEqual(triage.parse_stats(log)["execs"], 100)

    def test_status_line_alone_is_not_a_final_count(self):
        log = START + self.STATUS
        self.assertIsNone(triage.final_execs(log))
        self.assertEqual(triage.parse_stats(log)["execs"], 64)

    def test_no_stats_at_all(self):
        self.assertIsNone(triage.final_execs(""))
        self.assertIsNone(triage.final_execs("stat::peak_rss_mb: 30\n"))

    def test_several_final_stats_blocks_are_not_one_count(self):
        # -jobs=2: the parent copies each job's log, so the log holds one final-stats block per job. A killed job
        # would leave none, so the blocks are never taken as the count of the whole segment.
        job = "================== Job %d exited with exit code 0 ============\n" + self.STATUS \
            + "stat::number_of_executed_units: %d\nstat::peak_rss_mb: 30\n"
        log = job % (0, 40) + job % (1, 25)
        self.assertIsNone(triage.final_execs(log))
        self.assertEqual(triage.parse_stats(log)["execs"], 25)      # parse_stats keeps the last job only


if __name__ == "__main__":
    unittest.main()
