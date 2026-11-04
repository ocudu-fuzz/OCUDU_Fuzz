"""B-plan catalog/CMake checks using test-only input and passthrough mutation code."""
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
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
MUTATOR_SYMBOL = " T LLVMFuzzerCustomMutator"
# Non-official RLC harnesses (not in targets.json, so not in official experiments).
# rlc_um_rx_sn12_fuzzer: going-deeper (b), R1. See harness/rlc/README.md "RX 엔티티 하니스".
NON_CATALOG_RLC = {"rlc_um_rx_sn12_fuzzer"}


def defined_symbols(path):
    return subprocess.run(["nm", "--defined-only", str(path)], capture_output=True, text=True, check=True).stdout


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
        # Only *_fuzzer tokens are compared, not how R3's fragment calls its helper.
        # NON_CATALOG_RLC: harnesses registered in that file on purpose but kept out of targets.json.
        rlc = (ROOT / "harness/rlc/CMakeLists.txt").read_text()
        tokens = set(re.findall(r"\b(rlc_\w+_sn\d+\w*_fuzzer)\b", rlc))
        catalog = {p["base"] for p in PROFILES if p["layer"] == "rlc"}
        self.assertEqual(NON_CATALOG_RLC - tokens, set(), "stale NON_CATALOG_RLC entry")
        self.assertEqual(NON_CATALOG_RLC & catalog, set(),
                         "NON_CATALOG_RLC entry is in targets.json: remove it from NON_CATALOG_RLC")
        self.assertEqual(tokens - NON_CATALOG_RLC, catalog)
        m4 = json.loads((ROOT / "runner/experiments/m4-prelim.json").read_text())
        self.assertEqual(m4["arms"]["baseline"], {p["id"]: p["base"] for p in PROFILES})
        self.assertEqual(next(p["base"] for p in PROFILES if p["layer"] == "mac"), "mac_ul_sch_pdu_fuzzer")

    def test_experiment_mappings_match_catalog(self):
        for name in CONFIGS.EXPERIMENTS:
            current = json.loads((ROOT / "runner/experiments" / name).read_text())
            self.assertEqual(current, CONFIGS.synchronize(current, PROFILES))
            for mapping in current["arms"].values():
                self.assertEqual(set(mapping), {p["id"] for p in PROFILES})

    def test_synchronize_touches_only_arms(self):
        config = {"name": "x", "reps": 9, "budget": {"seconds": 1}, "note": "{ not arms }",
                  "arms": {"baseline": {"old": "old_fuzzer"}, "field-aware": {}}}
        synced = CONFIGS.synchronize(config, PROFILES)
        self.assertEqual({k: v for k, v in synced.items() if k != "arms"},
                         {k: v for k, v in config.items() if k != "arms"})
        self.assertEqual(synced["arms"]["field-aware"]["mac_ul_sch"], "mac_ul_sch_pdu_fa_fuzzer")
        with self.assertRaisesRegex(ValueError, "unknown arm"):
            CONFIGS.synchronize(dict(config, arms={"random": {}}), PROFILES)

    def test_arms_lookup_ignores_the_word_inside_other_values(self):
        text = json.dumps({"note": 'see "arms": {x} and {"arms": 1}'}, indent=2)[:-2] + ',\n  "other": {"arms": {"inner": 1}},\n' \
               '  "arms": {"baseline": {"a": "b"}},\n  "tail": [1, 2]\n}\n'
        new = CONFIGS.replace_arms(text, {"baseline": {"c": "d"}})
        self.assertEqual(json.loads(new)["other"], {"arms": {"inner": 1}})
        self.assertEqual(json.loads(new)["arms"], {"baseline": {"c": "d"}})
        self.assertEqual(json.loads(new)["note"], json.loads(text)["note"])
        self.assertTrue(new.endswith('  "tail": [1, 2]\n}\n'))  # everything after the arms block is preserved
        with self.assertRaisesRegex(ValueError, "no top-level"):
            CONFIGS.replace_arms('{"x": {"arms": {}}}', {})

    def make_repo_copy(self, base):
        for rel in ("runner/experiment_configs.py", "harness/common/targets.json"):
            (base / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / rel, base / rel)
        (base / "runner/experiments").mkdir(exist_ok=True)

    def test_write_validates_every_file_before_writing_any(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.make_repo_copy(base)
            stale = {"name": "m4-prelim", "arms": {"baseline": {"old": "old_fuzzer"}}, "tail": 1}
            bad = {"name": "m6-axis1", "arms": {"random": {}}}
            (base / "runner/experiments/m4-prelim.json").write_text(json.dumps(stale))
            (base / "runner/experiments/m6-axis1.json").write_text(json.dumps(bad))
            before = {f.name: f.read_text() for f in (base / "runner/experiments").iterdir()}
            p = subprocess.run([sys.executable, str(base / "runner/experiment_configs.py"), "--write"],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn("unknown arm", p.stderr)
            self.assertEqual(before, {f.name: f.read_text() for f in (base / "runner/experiments").iterdir()})

    def test_write_keeps_everything_but_arms(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.make_repo_copy(base)
            text = '{\n  "name": "m4-prelim",\n  "arms": {"baseline": {"old": "old_fuzzer"}},\n  "reps": 3,\n  "note": "x"\n}\n'
            for name in CONFIGS.EXPERIMENTS:
                (base / "runner/experiments" / name).write_text(text)
            p = subprocess.run([sys.executable, str(base / "runner/experiment_configs.py"), "--write"],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            new = (base / "runner/experiments/m4-prelim.json").read_text()
            self.assertTrue(new.startswith('{\n  "name": "m4-prelim",\n  "arms": {'))
            self.assertTrue(new.endswith('},\n  "reps": 3,\n  "note": "x"\n}\n'))
            self.assertEqual(json.loads(new)["arms"]["baseline"]["mac_ul_sch"], "mac_ul_sch_pdu_fuzzer")

    def test_write_rewrites_only_the_arms_block(self):
        for name in CONFIGS.EXPERIMENTS:
            text = (ROOT / "runner/experiments" / name).read_text()
            arms = json.loads(text)["arms"]
            self.assertEqual(CONFIGS.replace_arms(text, arms), text)  # current files: byte-identical
            changed = CONFIGS.replace_arms(text, {"baseline": {"a": "b"}})
            head = text[:text.index('"arms"')]
            self.assertTrue(changed.startswith(head))
            self.assertEqual(json.loads(changed)["arms"], {"baseline": {"a": "b"}})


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
        # Same hook without extern "C": C++-mangled, libFuzzer would never see it.
        (self.layer / "mutator_no_extern_c.cpp").write_text(
            "#include <cstddef>\n#include <cstdint>\n"
            'extern "C" size_t LLVMFuzzerMutate(uint8_t*, size_t, size_t);\n'
            "size_t LLVMFuzzerCustomMutator(uint8_t* p,size_t n,size_t m,unsigned) { return LLVMFuzzerMutate(p,n,m); }\n")
        # Hook whose work lives in a second static library (transitive dependency).
        (self.layer / "mutator_helper.cpp").write_text(
            "#include <cstddef>\n#include <cstdint>\n"
            'extern "C" size_t LLVMFuzzerMutate(uint8_t*, size_t, size_t);\n'
            "size_t helper_mutate(uint8_t* p,size_t n,size_t m) { return LLVMFuzzerMutate(p,n,m); }\n")
        (self.layer / "mutator_uses_helper.cpp").write_text(
            "#include <cstddef>\n#include <cstdint>\n"
            "size_t helper_mutate(uint8_t*,size_t,size_t);\n"
            'extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* p,size_t n,size_t m,unsigned) '
            "{ return helper_mutate(p,n,m); }\n")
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

    def build(self, names, ok=True):
        p = subprocess.run(["cmake", "--build", str(self.base / "build"), "--parallel", "2", "--target"] + names,
                           capture_output=True, text=True, timeout=90)
        if ok:
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p

    def assert_mutator_only_in_fa(self, prefix):
        seen = 0
        for name, _, path in self.manifest():
            if name.startswith(prefix):
                seen += 1
                self.assertEqual(MUTATOR_SYMBOL in defined_symbols(path), name.endswith("_fa_fuzzer"), name)
        self.assertEqual(seen, 2)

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
                self.assertEqual(MUTATOR_SYMBOL in defined_symbols(row[2]), key == "field_aware")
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
        self.assert_mutator_only_in_fa("rlc_am_status_sn12")

    def test_static_mutator_behind_interface_target(self):
        p = self.configure("add_library(test_mutator STATIC mutator.cpp)\n"
                           "add_library(test_mutator_api INTERFACE)\n"
                           "target_link_libraries(test_mutator_api INTERFACE test_mutator)\n"
                           "ocudu_fuzz_add_harness_pair(rlc_am_status_sn12 SOURCES input.cpp MUTATOR_LIBS test_mutator_api)\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.build(["rlc_am_status_sn12_fuzzer", "rlc_am_status_sn12_fa_fuzzer"])
        self.assert_mutator_only_in_fa("rlc_am_status_sn12")

    def test_static_mutator_with_transitive_static_dependency(self):
        p = self.configure("add_library(test_helper STATIC mutator_helper.cpp)\n"
                           "add_library(test_mutator STATIC mutator_uses_helper.cpp)\n"
                           "target_link_libraries(test_mutator PUBLIC test_helper)\n"
                           "ocudu_fuzz_add_harness_pair(rlc_am_status_sn12 SOURCES input.cpp MUTATOR_LIBS test_mutator)\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.build(["rlc_am_status_sn12_fuzzer", "rlc_am_status_sn12_fa_fuzzer"])
        self.assert_mutator_only_in_fa("rlc_am_status_sn12")
        fa = next(path for name, _, path in self.manifest() if name == "rlc_am_status_sn12_fa_fuzzer")
        run = subprocess.run([fa, "-runs=50"], capture_output=True, text=True, timeout=20)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("found LLVMFuzzerCustomMutator", run.stderr)

    def test_mutator_without_extern_c_fails_the_fa_link(self):
        p = self.configure("ocudu_fuzz_add_harness_pair(rlc_am_status_sn12 SOURCES input.cpp "
                           "MUTATOR_SOURCES mutator_no_extern_c.cpp)\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.build(["rlc_am_status_sn12_fuzzer"])
        fa = self.build(["rlc_am_status_sn12_fa_fuzzer"], ok=False)
        self.assertNotEqual(fa.returncode, 0)
        self.assertIn("LLVMFuzzerCustomMutator", fa.stdout + fa.stderr)

    def test_mutator_in_sources_contaminates_base_and_experiment_refuses_it(self):
        # The build cannot tell a misplaced mutator source; runner/experiment.py preflight (nm) refuses the binary.
        p = self.configure("ocudu_fuzz_add_harness_pair(rlc_am_status_sn12 SOURCES input.cpp mutator.cpp "
                           "MUTATOR_SOURCES mutator.cpp)\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.build(["rlc_am_status_sn12_fuzzer", "rlc_am_status_sn12_fa_fuzzer"])
        rows = {name: {"path": path} for name, _, path in self.manifest()}
        self.assertIn(MUTATOR_SYMBOL, defined_symbols(rows["rlc_am_status_sn12_fuzzer"]["path"]))
        sys.path.insert(0, str(ROOT / "runner"))
        try:
            import experiment
        finally:
            sys.path.pop(0)
        arms = {"baseline": {"rlc_am_status_sn12": "rlc_am_status_sn12_fuzzer"},
                "field-aware": {"rlc_am_status_sn12": "rlc_am_status_sn12_fa_fuzzer"}}
        with self.assertRaisesRegex(ValueError, "baseline arm binary rlc_am_status_sn12_fuzzer defines"):
            experiment.check_custom_mutators(arms, rows)

    def test_field_aware_only_helper_next_to_existing_base(self):
        # R3 style: keep the existing base registration, add only the FA binary from the same wrapper.
        p = self.configure("ocudu_fuzz_add_harness(rlc_am_status_sn12_fuzzer SOURCES input.cpp "
                           "DEFINITIONS R3_RLC_SN_BITS=12)\n"
                           "ocudu_fuzz_add_field_aware(rlc_am_status_sn12 SOURCES input.cpp "
                           "DEFINITIONS R3_RLC_SN_BITS=12 MUTATOR_SOURCES mutator.cpp)\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.build(["rlc_am_status_sn12_fuzzer", "rlc_am_status_sn12_fa_fuzzer"])
        self.assert_mutator_only_in_fa("rlc_am_status_sn12")
        provenance = (self.base / "build/harnesses/field_aware.tsv").read_text().splitlines()
        self.assertEqual(len(provenance), 2)
        self.assertTrue(provenance[1].startswith("rlc_am_status_sn12_fa_fuzzer\t") and "mutator.cpp" in provenance[1])

    def test_build_info_lines_for_libs_only_and_sources_only_mutators(self):
        # An empty column must not shift the other one (bash `read` with a tab IFS merges empty fields).
        p = self.configure("add_library(test_mutator STATIC mutator.cpp)\n"
                           "ocudu_fuzz_add_harness_pair(rlc_am_status_sn12 SOURCES input.cpp MUTATOR_LIBS test_mutator)\n"
                           "ocudu_fuzz_add_harness_pair(rlc_am_status_sn18 SOURCES input.cpp MUTATOR_SOURCES mutator.cpp "
                           "mutator_helper.cpp)\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        out = subprocess.run(["bash", "-c", 'source "$1"; print_fa_mutators "$2"', "x",
                              str(ROOT / "scripts/fa_build_info.sh"), str(self.base / "build/harnesses/field_aware.tsv")],
                             capture_output=True, text=True, check=True).stdout.splitlines()
        lines = dict(line.split("=", 1) for line in out)
        self.assertEqual(lines["fa_mutator.rlc_am_status_sn12_fa_fuzzer"], "sources: libs:test_mutator")
        sources = lines["fa_mutator.rlc_am_status_sn18_fa_fuzzer"]
        self.assertTrue(sources.startswith("sources:") and sources.endswith(" libs:"), sources)
        self.assertIn("mutator.cpp,", sources)
        self.assertIn("mutator_helper.cpp", sources)

    def build_info_function(self, call, env=None):
        out = subprocess.run(["bash", "-c", 'set -euo pipefail; source "$1"; ' + call, "x",
                              str(ROOT / "scripts/fa_build_info.sh")], capture_output=True, text=True, check=True,
                             env=dict({k: v for k, v in os.environ.items() if k != "OCUDU_FUZZ_SKIP_KNOWN"}, **(env or {})))
        return dict(line.split("=", 1) for line in out.stdout.splitlines())

    def test_build_info_skip_known_mirrors_cmake_defined_semantics(self):
        # harness/mac/CMakeLists.txt: if(DEFINED ENV{OCUDU_FUZZ_SKIP_KNOWN}) -> ON even for "0" or "" (D18 9, #51).
        self.assertEqual(self.build_info_function("print_skip_known"), {"skip_known": "OFF", "skip_known_env": "unset"})
        for value in ("1", "0", ""):
            self.assertEqual(self.build_info_function("print_skip_known", {"OCUDU_FUZZ_SKIP_KNOWN": value}),
                             {"skip_known": "ON", "skip_known_env": value})
        cmake = (ROOT / "harness/mac/CMakeLists.txt").read_text()
        self.assertIn("if(DEFINED ENV{OCUDU_FUZZ_SKIP_KNOWN})", cmake)      # the semantics the function mirrors

    def test_build_info_schema_lines_have_the_default_path_and_a_sha256_of_each_schema(self):
        import hashlib
        out = subprocess.run(["bash", "-c", 'set -euo pipefail; source "$1"; print_schema_info "$2"', "x",
                              str(ROOT / "scripts/fa_build_info.sh"), str(ROOT)], capture_output=True, text=True,
                             check=True).stdout.splitlines()
        info = dict(line.split("=", 1) for line in out)
        self.assertEqual(info["mac_schema_default"], str(ROOT / "schemas/mac_ulsch_schema.json"))
        # drift guard: the path print_schema_info reports is the one harness/mac/CMakeLists.txt compiles into the FA
        # binary (build.sh passes -DOCUDU_FUZZ_ROOT="${ROOT}", and print_schema_info is called with "${ROOT}")
        cmake = (ROOT / "harness/mac/CMakeLists.txt").read_text()
        self.assertIn('"OCUDU_MUTATE_MAC_SCHEMA_DEFAULT=\\"${OCUDU_FUZZ_ROOT}/schemas/mac_ulsch_schema.json\\""', cmake)
        self.assertRegex(cmake, r'target_compile_definitions\(\s*mac_ul_sch_pdu_fa_fuzzer\s+PRIVATE\s+"OCUDU_MUTATE_MAC_SCHEMA_DEFAULT=')
        build_sh = (ROOT / "scripts/build.sh").read_text()
        self.assertIn('-DOCUDU_FUZZ_ROOT="${ROOT}"', build_sh)
        self.assertIn('print_schema_info "${ROOT}"', build_sh)
        files = sorted((ROOT / "schemas").glob("*.json"))
        self.assertIn("mac_ulsch_schema.json", [f.name for f in files])
        self.assertEqual({k for k in info if k.startswith("schema_sha256.")}, {"schema_sha256." + f.name for f in files})
        for f in files:
            self.assertEqual(info["schema_sha256." + f.name], hashlib.sha256(f.read_bytes()).hexdigest())
        empty = self.base / "norepo"
        empty.mkdir()
        self.assertEqual(subprocess.run(["bash", "-c", 'set -euo pipefail; source "$1"; print_schema_info "$2"', "x",
                                         str(ROOT / "scripts/fa_build_info.sh"), str(empty)],
                                        capture_output=True, text=True, check=True).stdout, "")

    def test_field_aware_helper_requires_a_mutator(self):
        p = self.configure("ocudu_fuzz_add_field_aware(rlc_am_status_sn12 SOURCES input.cpp)\n")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("MUTATOR_SOURCES or MUTATOR_LIBS is required", " ".join(p.stderr.split()))

    def test_sn_bits_must_match_catalog(self):
        for call in ("ocudu_fuzz_add_harness_pair(rlc_am_status_sn12 SOURCES input.cpp DEFINITIONS -DR3_RLC_SN_BITS=18)",
                     "ocudu_fuzz_add_harness_pair(rlc_am_status_sn12 SOURCES input.cpp DEFINITIONS R3_RLC_SN_BITS=18)",
                     "ocudu_fuzz_add_field_aware(rlc_am_status_sn12 SOURCES input.cpp DEFINITIONS R3_RLC_SN_BITS=18 "
                     "MUTATOR_SOURCES mutator.cpp)"):
            with self.subTest(call=call.split("(")[0]):
                p = self.configure(call + "\n")
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("R3_RLC_SN_BITS=18 but targets.json sn_bits=12", " ".join(p.stderr.split()))

    def test_editing_the_catalog_triggers_reconfigure(self):
        p = self.configure("ocudu_fuzz_add_harness_pair(rlc_am_status_sn12 SOURCES input.cpp)\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        ninja = (self.base / "build/build.ninja").read_text()
        self.assertIn(str(ROOT / "harness/common/targets.json"), ninja)


if __name__ == "__main__":
    unittest.main()
