"""Integration checks for paired seed corpora and required coverage output."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class ExperimentInputTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.build = self.base / "build"
        self.cov_build = self.base / "coverage-build"
        self.binary = self.base / "fuzzer"
        self.binary.write_text(
            "#!/usr/bin/env python3\nimport os, pathlib\n"
            "p = os.environ.get('LLVM_PROFILE_FILE')\n"
            "if p: pathlib.Path(p).write_bytes(b'profile')\n"
            "print('stat::number_of_executed_units: 100')\n")
        self.binary.chmod(0o755)
        self.plain = "rlc_status_fuzzer"
        self.aware = "rlc_status_fa_fuzzer"
        for build, names in [(self.build, [self.plain, self.aware]), (self.cov_build, [self.plain])]:
            h = build / "harnesses"
            h.mkdir(parents=True)
            (h / "manifest.tsv").write_text("name\tlayer\tpath\n" + "".join(
                "%s\trlc\t%s\n" % (name, self.binary) for name in names))
            (h / "build_info.txt").write_text("build_mode=coverage\n")
        seeds = self.base / "seeds" / self.plain
        seeds.mkdir(parents=True)
        (seeds / "sample").write_bytes(b"same PDU")
        self.cfg = {"name": "test", "reps": 1, "budget": {"seconds": 2},
                    "seed_dir": str(seeds.parent),
                    "arms": {"baseline": {"status": self.plain}, "field-aware": {"status": self.aware}}}
        self.tools = self.base / "llvm"
        self.tools.mkdir()
        export = {"data": [{"totals": {m: {"covered": 1, "count": 2, "percent": 50}
                                       for m in ("lines", "branches", "functions", "regions")}, "files": []}]}
        scripts = {
            "llvm-profdata": "import pathlib,sys\npathlib.Path(sys.argv[sys.argv.index('-o')+1]).touch()\n",
            "llvm-cov": "print(%r)\n" % json.dumps(export),
        }
        for name, body in scripts.items():
            p = self.tools / name
            p.write_text("#!/usr/bin/env python3\n" + body)
            p.chmod(0o755)

    def experiment(self, coverage=False, repo=ROOT):
        cfg = self.base / "config.json"
        cfg.write_text(json.dumps(self.cfg))
        command = [sys.executable, str(repo / "runner/experiment.py"), str(cfg),
                   "--build-dir", str(self.build), "--cov-build-dir", str(self.cov_build),
                   "--out", str(self.base / "experiments"), "--parallel", "1"]
        if coverage:
            command.append("--coverage")
        p = subprocess.run(command, capture_output=True, text=True,
                           env=dict(os.environ, LLVM_BIN=str(self.tools)), timeout=30)
        directory = next((self.base / "experiments").iterdir())
        return p, directory, json.loads((directory / "experiment.json").read_text())

    def test_binary_specific_seeds_are_shared_and_verified(self):
        p, directory, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        expected = index["seed_corpora"]["status"]["sha256"]
        for run in index["runs"]:
            records = [json.loads(line) for line in (Path(run["run_dir"]) / "results.jsonl").read_text().splitlines()]
            self.assertEqual(records[0]["seed_corpus_sha256"], expected)
            binary = next(iter(run["targets"].values()))
            self.assertEqual((Path(run["run_dir"]) / binary / "corpus/sample").read_bytes(), b"same PDU")
        self.assertEqual(index["status"], "completed")

    def test_missing_explicit_seeds_fail_before_running(self):
        self.cfg["seed_dir"] = str(self.base / "missing")
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2)
        self.assertEqual(index["runs"], [])
        self.assertEqual(index["status"], "failed")

    def test_mismatched_logical_targets_are_rejected(self):
        self.cfg["arms"]["field-aware"] = {"other": self.aware}
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2)
        self.assertEqual(index["runs"], [])

    def test_missing_coverage_binary_fails_before_running(self):
        p, _, index = self.experiment(coverage=True)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(index["runs"], [])

    def test_shared_coverage_binary_preserves_arm_target_keys(self):
        self.cfg["coverage_targets"] = {"status": self.plain}
        p, _, index = self.experiment(coverage=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        for run in index["runs"]:
            binary = next(iter(run["targets"].values()))
            cov = json.loads((Path(run["run_dir"]) / "coverage.json").read_text())
            self.assertEqual(cov["targets"][binary]["binary"], self.plain)
            self.assertEqual(cov["targets"][binary]["lines"]["percent"], 50)

    def test_success_exit_without_coverage_data_is_rejected(self):
        repo = self.base / "repo"
        shutil.copytree(ROOT / "runner", repo / "runner")
        shutil.copytree(ROOT / "oracle", repo / "oracle")
        self.cfg["coverage_targets"] = {"status": self.plain}
        (repo / "runner/coverage.py").write_text(
            "import pathlib,json,sys\n"
            "def load_manifest(build): return {%r: {'layer':'rlc'}}, {}\n" % self.plain +
            "def layer_of(name, layer): return layer\n"
            "if __name__ == '__main__':\n"
            " p=pathlib.Path(sys.argv[sys.argv.index('--run-dir')+1])\n"
            " (p/'coverage.json').write_text(json.dumps({'targets':{}}))\n")
        p, _, index = self.experiment(coverage=True, repo=repo)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertEqual(index["status"], "failed")
        self.assertIn("coverage output incomplete", index["error"])

    def elf_binaries(self):
        """Two real ELF 'harnesses': plain (no custom mutator) and aware (defines LLVMFuzzerCustomMutator)."""
        compiler = shutil.which("cc") or shutil.which("clang-18")
        if not compiler or not shutil.which("nm"):
            self.skipTest("C compiler and nm required")
        body = '#include <stdio.h>\nint main(void){puts("stat::number_of_executed_units: 100");return 0;}\n'
        hook = ('#include <stddef.h>\nsize_t LLVMFuzzerCustomMutator(unsigned char*d,size_t n,size_t m,unsigned s)'
                '{(void)d;(void)m;(void)s;return n;}\n')
        paths = {}
        for name, source in ((self.plain, body), (self.aware, hook + body)):
            src = self.base / (name + ".c")
            src.write_text(source)
            paths[name] = self.base / name
            subprocess.run([compiler, str(src), "-o", str(paths[name])], check=True, timeout=30)
        return paths

    def use_binaries(self, plain, aware):
        (self.build / "harnesses/manifest.tsv").write_text(
            "name\tlayer\tpath\n%s\trlc\t%s\n%s\trlc\t%s\n" % (self.plain, plain, self.aware, aware))

    def test_custom_mutator_presence_is_checked_per_arm(self):
        paths = self.elf_binaries()
        self.use_binaries(paths[self.plain], paths[self.aware])
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(index["custom_mutator_checks"],
                         {self.plain: "ok: custom mutator absent", self.aware: "ok: custom mutator present"})

    def test_baseline_with_custom_mutator_is_refused(self):
        # e.g. the mutator source was put in SOURCES and contaminated the base binary
        paths = self.elf_binaries()
        self.use_binaries(paths[self.aware], paths[self.aware])
        self.cfg["arms"]["field-aware"] = {"status": self.aware}
        self.cfg["arms"]["baseline"] = {"status": self.plain}
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertEqual(index["runs"], [])
        self.assertIn("baseline arm binary %s defines LLVMFuzzerCustomMutator" % self.plain, index["error"])

    def test_field_aware_without_custom_mutator_is_refused(self):
        paths = self.elf_binaries()
        self.use_binaries(paths[self.plain], paths[self.plain])
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("field-aware arm binary %s does not define" % self.aware, index["error"])

    def elf_variant(self, name, hook_source, extra_flags=()):
        compiler = shutil.which("cc") or shutil.which("clang-18")
        if not compiler or not shutil.which("nm"):
            self.skipTest("C compiler and nm required")
        src = self.base / (name + ".c")
        src.write_text('#include <stdio.h>\n#include <stddef.h>\n' + hook_source +
                       'int main(void){puts("stat::number_of_executed_units: 100");return 0;}\n')
        out = self.base / name
        subprocess.run([compiler, str(src), "-o", str(out), *extra_flags], check=True, timeout=30)
        return out

    HOOK = 'size_t LLVMFuzzerCustomMutator(unsigned char*d,size_t n,size_t m,unsigned s){(void)d;(void)m;(void)s;return n;}\n'

    def test_weak_global_mutator_counts_as_present_but_local_does_not(self):
        plain = self.elf_variant("plain_bin", "")
        weak = self.elf_variant("weak_bin", "__attribute__((weak)) " + self.HOOK)
        local = self.elf_variant("local_bin", "__attribute__((used)) static " + self.HOOK)
        self.use_binaries(plain, weak)
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)  # W is accepted for field-aware
        shutil.rmtree(self.base / "experiments")
        self.use_binaries(plain, local)
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("local/non-exported", index["error"])
        shutil.rmtree(self.base / "experiments")
        self.use_binaries(local, local)  # a local mutator in the baseline arm is still contamination
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("baseline arm binary", index["error"])

    def test_stripped_binary_is_refused(self):
        plain = self.elf_variant("plain_bin", "")
        stripped = self.elf_variant("stripped_bin", self.HOOK, ("-s",))
        self.use_binaries(plain, stripped)
        p, _, index = self.experiment()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertEqual(index["runs"], [])
        self.assertIn("no symbols", index["error"])

    def test_empty_required_corpus_is_not_success(self):
        p = subprocess.run([sys.executable, str(ROOT / "runner/coverage.py"),
                            "--cov-build-dir", str(self.cov_build), "--corpus-root", str(self.base / "empty"),
                            "--targets", self.plain, "--out", str(self.base / "cov-out")],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 2)
        result = json.loads((self.base / "cov-out/coverage.json").read_text())
        self.assertIn(self.plain, result["errors"])


if __name__ == "__main__":
    unittest.main()
