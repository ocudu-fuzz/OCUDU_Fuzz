"""Read-only corpus mapping and failure propagation checks for the collector."""

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
SPEC = importlib.util.spec_from_file_location("coverage_map_collect", Path(__file__).with_name("collect.py"))
collect = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collect)

TARGET = {"id": "rlc_um_data_sn6", "layer": "rlc", "base": "rlc_um_data_sn6_fuzzer",
          "field_aware": "rlc_um_data_sn6_fa_fuzzer"}


class CollectionTests(unittest.TestCase):
    def test_default_mapping_reads_base_inputs_and_excludes_notes(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            base = repo / "corpus/rlc" / TARGET["base"]
            base.mkdir(parents=True)
            for name, content in (("empty", b""), ("seed", b"\x01\x02"), ("README.md", b"note"), (".hidden", b"note")):
                (base / name).write_bytes(content)
            selected = collect.seed_files(repo, TARGET)
            before = collect.file_inventory(selected)
            self.assertEqual([p.name for p in selected], ["empty", "seed"])
            self.assertEqual(before[0]["size"], 0)
            self.assertEqual(collect.file_inventory(collect.seed_files(repo, TARGET)), before)

    def test_custom_root_requires_exact_baseline_name_no_fa_fallback(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / TARGET["field_aware"]).mkdir()
            (root / TARGET["field_aware"] / "seed").write_bytes(b"1")
            with self.assertRaisesRegex(collect.CollectionError, "baseline corpus"):
                collect.seed_files(root, TARGET, root)
            (root / TARGET["base"]).mkdir()
            (root / TARGET["base"] / "seed").write_bytes(b"2")
            self.assertEqual(collect.seed_files(root, TARGET, root)[0].read_bytes(), b"2")

    def test_symlink_inputs_and_empty_corpora_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base = root / TARGET["base"]
            base.mkdir()
            with self.assertRaisesRegex(collect.CollectionError, "no input"):
                collect.seed_files(root, TARGET, root)
            (root / "source").write_bytes(b"a")
            (base / "link").symlink_to(root / "source")
            with self.assertRaisesRegex(collect.CollectionError, "regular input"):
                collect.seed_files(root, TARGET, root)

    def test_output_cannot_replace_or_enter_input_or_build(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            repo, build, corpus = root / "repo", root / "build", root / "inputs"
            for p in (repo, build, corpus):
                p.mkdir()
            for out in (repo, build / "new", corpus / "new", repo / "schemas/new"):
                with self.subTest(out=out), self.assertRaises(collect.CollectionError):
                    collect.validate_output(out, repo, build, corpus)
            collect.validate_output(repo / "out/new", repo, build, corpus)

    def test_replay_failure_is_recorded_and_not_retried(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binary = root / "fail"
            binary.write_text("#!/bin/sh\nprintf 'intentional replay failure\\n' >&2\nexit 7\n")
            binary.chmod(0o755)
            seed = root / "seed"
            seed.write_bytes(b"input")
            out = root / "out"
            out.mkdir()
            provenance = {"status": "incomplete", "commands": []}
            recorder = collect.Recorder(out, provenance)
            with self.assertRaisesRegex(collect.CollectionError, "exit 7"):
                collect.replay(binary, [seed], out / "target", recorder, 5)
            self.assertEqual(len(provenance["commands"]), 1)
            record = provenance["commands"][0]
            self.assertEqual(record["returncode"], 7)
            self.assertIn("-runs=1", record["argv"])
            self.assertEqual(record["argv"][-1], str(seed))
            self.assertEqual(seed.read_bytes(), b"input")
            self.assertEqual(json.loads((out / "provenance.json").read_text())["status"], "incomplete")

    def test_preflight_failure_leaves_incomplete_provenance_no_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            repo, build, out = root / "repo", root / "build", root / "out"
            repo.mkdir()
            build.mkdir()
            with contextlib.redirect_stderr(io.StringIO()):
                code = collect.main(["--repo", str(repo), "--cov-build", str(build), "--out", str(out), "--phase", "seed"])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads((out / "provenance.json").read_text())["status"], "incomplete")
            self.assertFalse((out / "manifest.json").exists())

    def test_inherited_profile_and_stats_destinations_are_removed(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            provenance = {"status": "incomplete", "commands": []}
            recorder = collect.Recorder(out, provenance)
            keys = ("LLVM_PROFILE_FILE", "OCUDU_FUZZ_STATS_FILE", "OCUDU_FUZZ_MUTATION_STATS_FILE")
            with patch.dict(os.environ, {key: "/must-not-write/inherited" for key in keys}):
                stdout = recorder.run([sys.executable, "-c",
                    "import json, os; print(json.dumps({k: os.environ.get(k) for k in " + repr(keys) + "}))"], cwd=out)
            self.assertEqual(json.loads(stdout.read_text()), {key: None for key in keys})
            self.assertEqual(set(provenance["commands"][0]["removed_inherited_environment"]), set(keys))


if __name__ == "__main__":
    unittest.main()
