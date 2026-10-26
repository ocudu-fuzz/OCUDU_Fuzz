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


if __name__ == "__main__":
    unittest.main()
