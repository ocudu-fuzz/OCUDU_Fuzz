"""count_mutation() (contract v1.2 H11, D21): separate shared counter, H10 counter unchanged."""
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]


class MutationCounterTests(unittest.TestCase):
    def setUp(self):
        ocudu = ROOT / "third_party/ocudu"
        if not shutil.which("clang++-18") or not (ocudu / "include/ocudu/adt/byte_buffer.h").exists():
            self.skipTest("Clang 18 and pinned OCUDU headers required")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        source = self.base / "counter.cpp"
        source.write_text('#include "ocudu_fuzz/harness_common.h"\n'
                          "int main(){\n"
                          "  ocudu_fuzz::count_input(true);\n"
                          "  ocudu_fuzz::count_mutation(false);\n"
                          "  ocudu_fuzz::count_mutation(true);\n"
                          "  ocudu_fuzz::count_mutation(true);\n"
                          "}\n")
        command = ["clang++-18", "-std=c++17"]
        for directory in (ROOT / "harness/common/include", ocudu, ocudu / "include", ocudu / "external",
                          ocudu / "external/fmt/include"):
            command += ["-I", str(directory)]
        p = subprocess.run(command + [str(source), "-o", str(self.base / "counter")], capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_counts_go_to_their_own_files(self):
        env = dict(os.environ, OCUDU_FUZZ_STATS_FILE=str(self.base / "valid.bin"),
                   OCUDU_FUZZ_MUTATION_STATS_FILE=str(self.base / "mutation.bin"))
        subprocess.run([str(self.base / "counter")], check=True, env=env, timeout=10)
        valid = (self.base / "valid.bin").read_bytes()
        self.assertEqual(len(valid), 16)                                        # H10 file: still exactly 16 bytes
        self.assertEqual(struct.unpack("<QQ", valid), (1, 1))
        self.assertEqual(struct.unpack("<QQ", (self.base / "mutation.bin").read_bytes()), (3, 2))

    def test_without_the_variables_nothing_is_written(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("OCUDU_FUZZ_")}
        subprocess.run([str(self.base / "counter")], check=True, env=env, cwd=str(self.base), timeout=10)
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ["counter", "counter.cpp"])

    def test_mutation_counter_alone_does_not_create_the_h10_file(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("OCUDU_FUZZ_")}
        env["OCUDU_FUZZ_MUTATION_STATS_FILE"] = str(self.base / "mutation.bin")
        subprocess.run([str(self.base / "counter")], check=True, env=env, timeout=10)
        self.assertTrue((self.base / "mutation.bin").exists())
        self.assertFalse((self.base / "valid.bin").exists())


class MutationCounterHeaderOnlyTests(unittest.TestCase):
    """ocudu_fuzz/mutation_counter.h alone: -I harness/common/include and nothing else (no OCUDU include paths)."""

    def setUp(self):
        if not shutil.which("clang++-18"):
            self.skipTest("Clang 18 required")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        source = self.base / "counter_only.cpp"
        source.write_text('#include "ocudu_fuzz/mutation_counter.h"\n'
                          "int main(){\n"
                          "  ocudu_fuzz::count_mutation(true);\n"
                          "  ocudu_fuzz::count_mutation(false);\n"
                          "  ocudu_fuzz::count_mutation(true);\n"
                          "  ocudu_fuzz::count_mutation(true);\n"
                          "}\n")
        # Second TU: the header included twice across translation units must still share one counter (inline).
        other = self.base / "other_tu.cpp"
        other.write_text('#include "ocudu_fuzz/mutation_counter.h"\n'
                         "void other_tu_count(){ ocudu_fuzz::count_mutation(false); }\n"
                         "void* other_tu_counter(){ return &ocudu_fuzz::detail::mutations(); }\n")
        command = ["clang++-18", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(ROOT / "harness/common/include")]
        p = subprocess.run(command + [str(source), "-o", str(self.base / "counter_only")], capture_output=True,
                           text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_header_compiles_without_ocudu_and_writes_16_bytes(self):
        out = self.base / "mutation.bin"
        env = {k: v for k, v in os.environ.items() if not k.startswith("OCUDU_FUZZ_")}
        env["OCUDU_FUZZ_MUTATION_STATS_FILE"] = str(out)
        subprocess.run([str(self.base / "counter_only")], check=True, env=env, timeout=10)
        data = out.read_bytes()
        self.assertEqual(len(data), 16)
        self.assertEqual(struct.unpack("<QQ", data), (4, 3))                    # 4 calls, 3 of them fallback

    def test_without_the_variable_nothing_is_written(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("OCUDU_FUZZ_")}
        subprocess.run([str(self.base / "counter_only")], check=True, env=env, cwd=str(self.base), timeout=10)
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ["counter_only", "counter_only.cpp", "other_tu.cpp"])

    def test_h10_variable_is_not_used_by_the_mutation_counter(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("OCUDU_FUZZ_")}
        env["OCUDU_FUZZ_STATS_FILE"] = str(self.base / "valid.bin")
        subprocess.run([str(self.base / "counter_only")], check=True, env=env, timeout=10)
        self.assertFalse((self.base / "valid.bin").exists())

    def test_two_translation_units_share_one_counter(self):
        # Proves ONE instance: both TUs must see the same detail::mutations() address (a `static inline` or per-TU copy
        # would give two) and the same in-memory counts. The file content alone cannot prove it: two instances would
        # still add up in the same MAP_SHARED file.
        main = self.base / "two_tu_main.cpp"
        main.write_text('#include "ocudu_fuzz/mutation_counter.h"\n'
                        "void other_tu_count();\n"
                        "void* other_tu_counter();\n"
                        "int main(){\n"
                        "  ocudu_fuzz::count_mutation(true);\n"
                        "  other_tu_count();\n"
                        "  ocudu_fuzz::detail::mutation_counter& c = ocudu_fuzz::detail::mutations();\n"
                        "  if (&c != other_tu_counter()) return 3;               // two instances\n"
                        "  const uint64_t* slots = c.slots != nullptr ? c.slots : c.local;\n"
                        "  if (slots[0] != 2 || slots[1] != 1) return 4;         // counts not shared in memory\n"
                        "  return 0;\n"
                        "}\n")
        exe = self.base / "two_tu"
        p = subprocess.run(["clang++-18", "-std=c++17", "-I", str(ROOT / "harness/common/include"), str(main),
                            str(self.base / "other_tu.cpp"), "-o", str(exe)], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        base_env = {k: v for k, v in os.environ.items() if not k.startswith("OCUDU_FUZZ_")}
        # With the variable: file content plus the in-process checks.
        out = self.base / "two_tu.bin"
        env = dict(base_env, OCUDU_FUZZ_MUTATION_STATS_FILE=str(out))
        r = subprocess.run([str(exe)], env=env, timeout=10)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(struct.unpack("<QQ", out.read_bytes()), (2, 1))
        # Without the variable: counts stay in memory (c.local) and must still be shared.
        r = subprocess.run([str(exe)], env=base_env, cwd=str(self.base), timeout=10)
        self.assertEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
