"""B-plan catalog/CMake checks using test-only input and passthrough mutation code."""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import struct
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
PROFILES = json.loads((ROOT / "harness/common/targets.json").read_text())["targets"]
SPEC = importlib.util.spec_from_file_location("experiment_configs", ROOT / "runner/experiment_configs.py")
CONFIGS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONFIGS)


class CatalogTests(unittest.TestCase):
    def test_h10_counts_parser_success_and_rejection(self):
        ocudu = ROOT / "third_party/ocudu"
        if not shutil.which("clang++-18") or not (ocudu / "include/ocudu/adt/byte_buffer.h").exists():
            self.skipTest("Clang 18 and pinned OCUDU headers required")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "counter.cpp"
            source.write_text('#include "ocudu_fuzz/harness_common.h"\n'
                              'int main(){ocudu_fuzz::count_input(false);ocudu_fuzz::count_input(true);}\n')
            command = ["clang++-18", "-std=c++17"]
            for directory in (ROOT / "harness/common/include", ocudu, ocudu / "include",
                              ocudu / "external", ocudu / "external/fmt/include"):
                command += ["-I", str(directory)]
            p = subprocess.run(command + [str(source), "-o", str(base / "counter")],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(p.returncode, 0, p.stderr)
            subprocess.run([str(base / "counter")], check=True,
                           env=dict(os.environ, OCUDU_FUZZ_STATS_FILE=str(base / "stats")), timeout=10)
            self.assertEqual(struct.unpack("<QQ", (base / "stats").read_bytes()), (2, 1))

    def test_seven_unique_pairs_and_existing_logical_ids(self):
        names = [p[key] for p in PROFILES for key in ("base", "field_aware")]
        self.assertEqual(len(PROFILES), 7)
        self.assertEqual(len(set(names)), 14)
        self.assertEqual(sum(p["layer"] == "mac" for p in PROFILES), 1)
        self.assertEqual([p["sn_bits"] for p in PROFILES if p["layer"] == "rlc"], [6, 12, 12, 18, 12, 18])
        for p in PROFILES:
            self.assertTrue(p["base"].endswith("_fuzzer"))
            self.assertEqual(p["field_aware"], p["base"][:-len("_fuzzer")] + "_fa_fuzzer")

    def test_catalog_keeps_existing_binary_names(self):
        # Base names = names already on main: R3 harness/rlc (#12), MAC #32, runner/experiments/m4-prelim.json.
        rlc = (ROOT / "harness/rlc/CMakeLists.txt").read_text()
        registered = set(re.findall(r"^r3_add_rlc_fuzzer\((\w+)", rlc, re.M))
        self.assertEqual(registered, {p["base"] for p in PROFILES if p["layer"] == "rlc"})
        m4 = json.loads((ROOT / "runner/experiments/m4-prelim.json").read_text())
        self.assertEqual(m4["arms"]["baseline"], {p["id"]: p["base"] for p in PROFILES})
        self.assertEqual(next(p["base"] for p in PROFILES if p["layer"] == "mac"), "mac_ul_sch_pdu_fuzzer")

    def test_experiment_mappings_preserve_budgets_and_match_catalog(self):
        for name in ("m4-prelim.json", "m6-axis1.json"):
            current = json.loads((ROOT / "runner/experiments" / name).read_text())
            self.assertEqual(current, CONFIGS.synchronize(current, PROFILES))
            self.assertEqual(len(current["arms"]["baseline"]), 7)
            self.assertEqual(current["reps"], 3)
            self.assertEqual(current["budget"]["cases"], 10000 if name.startswith("m4") else 100000)


@unittest.skipUnless(shutil.which("clang++-18") and shutil.which("cmake") and shutil.which("ninja"),
                     "CMake/Ninja/Clang 18 required")
class CMakeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.layer = self.base / "profiles"
        self.layer.mkdir()
        (self.layer / "input.cpp").write_text(
            "#include <cstddef>\n#include <cstdint>\n"
            'extern "C" int LLVMFuzzerTestOneInput(const uint8_t*, size_t) { return 0; }\n')
        (self.layer / "mutator.cpp").write_text(
            "#include <cstddef>\n#include <cstdint>\n"
            'extern "C" size_t LLVMFuzzerMutate(uint8_t*, size_t, size_t);\n'
            'extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* p,size_t n,size_t m,unsigned) '
            "{ return LLVMFuzzerMutate(p,n,m); }\n")
        (self.base / "CMakeLists.txt").write_text(
            "cmake_minimum_required(VERSION 3.19)\nproject(catalog_test LANGUAGES CXX)\n"
            "add_library(ocudu_support INTERFACE)\nadd_library(ocudulog INTERFACE)\n"
            # OCUDU_FUZZ_ROOT = this temp dir: the repo's own harness/mac|rlc layers (which need the real OCUDU tree)
            # are skipped, only the test layer below is registered.
            'set(OCUDU_FUZZ_ROOT "%s")\nadd_subdirectory("%s/harness/common" common)\n' % (self.base, ROOT))

    def configure(self, content, required=False):
        (self.layer / "CMakeLists.txt").write_text(content)
        return subprocess.run(["cmake", "-S", str(self.base), "-B", str(self.base / "build"), "-G", "Ninja",
                               "-DCMAKE_CXX_COMPILER=clang++-18", "-DOCUDU_FUZZ_EXTRA_LAYERS=" + str(self.layer),
                               "-DOCUDU_FUZZ_REQUIRE_FIELD_AWARE=" + ("ON" if required else "OFF")],
                              capture_output=True, text=True, timeout=30)

    def manifest(self):
        return [line.split("\t") for line in (self.base / "build/harnesses/manifest.tsv").read_text().splitlines()[1:]]

    def build(self, names):
        p = subprocess.run(["cmake", "--build", str(self.base / "build"), "--parallel", "2", "--target"] + names,
                           capture_output=True, text=True, timeout=90)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p

    def test_fourteen_real_executables_have_mutator_only_in_fa(self):
        p = self.configure('foreach(profile IN LISTS OCUDU_FUZZ_PROFILES)\n'
                           ' ocudu_fuzz_add_harness_pair(${profile} SOURCES input.cpp MUTATOR_SOURCES mutator.cpp)\n'
                           'endforeach()\n', required=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        names = [p[key] for p in PROFILES for key in ("base", "field_aware")]
        t0 = time.monotonic()
        self.build(names)
        elapsed = time.monotonic() - t0
        rows = {r[0]: r for r in self.manifest()}
        self.assertTrue(set(names).issubset(rows))
        for profile in PROFILES:
            for key in ("base", "field_aware"):
                row = rows[profile[key]]
                self.assertEqual(row[1], profile["layer"])
                symbols = subprocess.run(["nm", "--defined-only", row[2]], capture_output=True, text=True, check=True).stdout
                self.assertEqual(" T LLVMFuzzerCustomMutator" in symbols, key == "field_aware")
                run = subprocess.run([row[2], "-runs=1"], capture_output=True, text=True, timeout=10)
                self.assertEqual(run.returncode, 0, run.stderr)
        t0 = time.monotonic()
        incremental = self.build(names)
        print("\nTest-only 14-executable build: %.2fs; unchanged rebuild: %.2fs" % (elapsed, time.monotonic() - t0))
        self.assertIn("no work to do", incremental.stdout)

    def test_missing_mutator_does_not_create_fake_fa(self):
        p = self.configure("ocudu_fuzz_add_harness_pair(rlc_am_status_sn12 SOURCES input.cpp)\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        names = [r[0] for r in self.manifest()]
        self.assertIn("rlc_am_status_sn12_fuzzer", names)
        self.assertNotIn("rlc_am_status_sn12_fa_fuzzer", names)

    def test_full_build_rejects_missing_field_aware_targets(self):
        p = self.configure('foreach(profile IN LISTS OCUDU_FUZZ_PROFILES)\n'
                           ' ocudu_fuzz_add_harness_pair(${profile} SOURCES input.cpp)\nendforeach()\n', required=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("Full baseline/field-aware build is incomplete", p.stderr)

    def test_existing_cmake_target_registers_unchanged(self):
        # A layer that calls ocudu_fuzz_add_harness() directly (as R3 harness/rlc does) keeps its name and gets the
        # catalog layer even from an extra layer directory; no output-name conversion.
        p = self.configure("ocudu_fuzz_add_harness(rlc_am_status_sn12_fuzzer SOURCES input.cpp)\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        rows = {r[0]: r for r in self.manifest()}
        self.assertEqual(rows["rlc_am_status_sn12_fuzzer"][1], "rlc")
        self.build(["rlc_am_status_sn12_fuzzer"])
        self.assertEqual(Path(rows["rlc_am_status_sn12_fuzzer"][2]).name, "rlc_am_status_sn12_fuzzer")
        self.assertTrue(Path(rows["rlc_am_status_sn12_fuzzer"][2]).is_file())

    def test_static_mutator_archive_is_extracted_only_for_fa(self):
        p = self.configure("add_library(test_mutator STATIC mutator.cpp)\n"
                           "ocudu_fuzz_add_harness_pair(rlc_am_status_sn12 SOURCES input.cpp MUTATOR_LIBS test_mutator)\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.build(["rlc_am_status_sn12_fuzzer", "rlc_am_status_sn12_fa_fuzzer"])
        for name, _, path in self.manifest():
            if name.startswith("rlc_am_status_sn12"):
                symbols = subprocess.run(["nm", "--defined-only", path], capture_output=True, text=True, check=True).stdout
                self.assertEqual(" T LLVMFuzzerCustomMutator" in symbols, name.endswith("_fa_fuzzer"))


if __name__ == "__main__":
    unittest.main()
