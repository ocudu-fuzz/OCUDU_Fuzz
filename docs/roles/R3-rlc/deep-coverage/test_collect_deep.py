"""Plan safety, fixed-input selection and fail-closed collection checks."""

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("deep_collector", Path(__file__).with_name("collect_deep.py"))
deep = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(deep)


class DeepCollectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.corpus = self.root / "corpus"
        self.corpus.mkdir()
        (self.corpus / "seed").write_bytes(b"input")
        self.case = {"label": "um6-seed", "binary": "rlc_um_data_sn6_fuzzer", "scope": "lib/rlc",
                     "corpus_dir": str(self.corpus), "description": "fixed parser seed inputs"}
        self.plan = self.root / "plan.json"

    def write_plan(self, cases):
        self.plan.write_text(json.dumps({"schema": "r3-deep-replay-plan/v1", "cases": cases}))
        return deep.load_plan(self.plan)

    def test_same_binary_multiple_distinct_labels_is_preserved(self):
        cases = [self.case, {**self.case, "label": "um6-control", "description": "explicit control"}]
        self.assertEqual(self.write_plan(cases)["cases"], cases)

    def test_duplicate_unsafe_or_conflicting_case_is_rejected(self):
        for cases in ([self.case, self.case], [{**self.case, "label": "../escape"}],
                      [{**self.case, "binary": "/tmp/binary"}],
                      [{**self.case, "corpus_dir": "relative"}],
                      [self.case, {**self.case, "label": "other", "scope": "lib/mac"}], []):
            with self.subTest(cases=cases), self.assertRaises(deep.CollectionError):
                self.write_plan(cases)

    def test_zero_byte_input_kept_notes_filtered_and_empty_corpus_rejected(self):
        (self.corpus / "empty").write_bytes(b"")
        for name in ("README", "README.md", "note.MARKDOWN", ".hidden"):
            (self.corpus / name).write_bytes(b"note")
        self.assertEqual([p.name for p in deep.corpus_files(self.corpus)], ["empty", "seed"])
        (self.corpus / "empty").unlink()
        (self.corpus / "seed").unlink()
        with self.assertRaisesRegex(deep.CollectionError, "no input"):
            deep.corpus_files(self.corpus)

    def test_symlink_directory_or_input_and_nested_directory_rejected(self):
        link = self.root / "link"
        link.symlink_to(self.corpus, target_is_directory=True)
        with self.assertRaises(deep.CollectionError):
            deep.corpus_files(link)
        (self.corpus / "linked").symlink_to(self.corpus / "seed")
        with self.assertRaises(deep.CollectionError):
            deep.corpus_files(self.corpus)
        (self.corpus / "linked").unlink()
        (self.corpus / "nested").mkdir()
        with self.assertRaises(deep.CollectionError):
            deep.corpus_files(self.corpus)

    def test_manifest_binary_escape_is_rejected(self):
        build = self.root / "build"
        (build / "harnesses").mkdir(parents=True)
        binary = self.root / "outside"
        binary.write_text("#!/bin/sh\nexit 0\n")
        binary.chmod(0o755)
        (build / "harnesses/build_info.txt").write_text("build_mode=coverage\n")
        (build / "harnesses/manifest.tsv").write_text(f"name\tlayer\tpath\nfoo\trlc\t{binary}\n")
        with self.assertRaisesRegex(deep.CollectionError, "inside selected coverage build"):
            deep.shared.build_metadata(build, [{"base": "foo", "field_aware": "foo", "layer": "rlc"}])

    def test_extra_layer_uses_configured_layer_directory(self):
        repo, build = self.root / "repo", self.root / "build"
        manifest_dir = build / "harnesses"
        manifest_dir.mkdir(parents=True)
        extra = repo / "harness/rlc/um_rx_seq"
        (manifest_dir / "build_info.txt").write_text(f"extra_layers={extra}\n")
        (manifest_dir / "manifest.tsv").write_text("name\tlayer\tpath\nseq\textra:um_rx_seq\t/build/seq\n")
        case = {"binary": "seq", "scope": "lib/rlc"}
        self.assertEqual(deep.manifest_targets(repo, build, [case])[0]["layer"], "um_rx_seq")
        with self.assertRaisesRegex(deep.CollectionError, "not configured"):
            deep.manifest_targets(repo, build, [{**case, "scope": "lib/mac"}])

    def test_existing_or_input_nested_output_is_refused(self):
        repo, build = self.root / "repo", self.root / "build"
        repo.mkdir()
        build.mkdir()
        self.write_plan([self.case])
        for out in (self.corpus, self.corpus / "new", build / "new", repo / "source/new"):
            with self.subTest(out=out), contextlib.redirect_stderr(io.StringIO()):
                code = deep.main(["--repo", str(repo), "--cov-build", str(build),
                                  "--plan", str(self.plan), "--out", str(out)])
                self.assertEqual(code, 2)
        self.assertEqual((self.corpus / "seed").read_bytes(), b"input")

    def test_failed_replay_leaves_incomplete_no_manifest_and_does_not_retry(self):
        repo, build, out = self.root / "repo", self.root / "build", self.root / "out"
        repo.mkdir()
        build.mkdir()
        binary = build / "fail"
        binary.write_text("#!/bin/sh\nexit 7\n")
        binary.chmod(0o755)
        self.write_plan([self.case])

        def fail_during_collection(args, output, recorder, plan, digest):
            deep.replay(binary, deep.corpus_files(self.corpus), output / "target", recorder, 5)

        with patch.object(deep, "collect", side_effect=fail_during_collection), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(deep.main(["--repo", str(repo), "--cov-build", str(build),
                "--plan", str(self.plan), "--out", str(out)]), 2)
        result = json.loads((out / "provenance.json").read_text())
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(len(result["commands"]), 1)
        self.assertEqual(result["commands"][0]["returncode"], 7)
        self.assertIn("-runs=1", result["commands"][0]["argv"])
        self.assertEqual(result["commands"][0]["argv"][-1], str(self.corpus / "seed"))
        self.assertFalse((out / "manifest.json").exists())
        self.assertEqual((self.corpus / "seed").read_bytes(), b"input")

    def test_successful_process_without_profile_is_failure(self):
        binary = self.root / "no-profile"
        binary.write_text("#!/bin/sh\nexit 0\n")
        binary.chmod(0o755)
        out = self.root / "out"
        out.mkdir()
        recorder = deep.Recorder(out, {"status": "incomplete", "commands": []})
        with self.assertRaisesRegex(deep.CollectionError, "no complete profile"):
            deep.replay(binary, deep.corpus_files(self.corpus), out / "target", recorder, 5)

    def synthetic_collection(self, missing_profdata=False):
        """Exercise the complete orchestration with tiny deterministic tool stubs."""
        repo, build, llvm, out = [self.root / name for name in ("repo", "build", "llvm", "out")]
        ocudu = repo / "third_party/ocudu"
        source = ocudu / "lib/rlc/parser.h"
        source.parent.mkdir(parents=True)
        source.write_text("inline void parser() {}\n")
        snapshot = repo / "source.snapshot.json"
        snapshot.write_text('{"source": "synthetic"}\n')
        (build / "harnesses").mkdir(parents=True)
        llvm.mkdir()
        binary = build / "harnesses" / self.case["binary"]
        binary.write_text("#!/usr/bin/env python3\nimport os\nfrom pathlib import Path\n"
                          "Path(os.environ['LLVM_PROFILE_FILE'].replace('%p','1').replace('%m','stub')).write_bytes(b'raw')\n")
        binary.chmod(0o755)
        (build / "harnesses/manifest.tsv").write_text(f"name\tlayer\tpath\n{binary.name}\trlc\t{binary}\n")
        (build / "harnesses/build_info.txt").write_text(
            "build_mode=coverage\nocudu_fuzz_commit=" + "a" * 40 + "\nocudu_commit=" + "b" * 40 + "\n")
        for name in ("CMakeCache.txt", "build.ninja"):
            (build / name).write_text("synthetic metadata\n")
        metric = {"count": 1, "covered": 1, "percent": 100}
        document = {"type": "llvm.coverage.json.export", "version": "2.0.1", "data": [{
            "files": [{"filename": str(source), "segments": [[1, 1, 1, True, True, False]],
                       "summary": {name: metric for name in ("lines", "branches", "functions", "instantiations", "regions")}}],
            "functions": [{"name": "_Z6parserv", "count": 1, "filenames": [str(source)],
                           "regions": [[1, 1, 1, 24, 1, 0, 0, 0]], "branches": []}], "totals": {}}]}
        lcov = f"SF:{source}\nDA:1,1\nend_of_record\n"
        tool = ("#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\n"
                "if '--version' in sys.argv: print('LLVM version 18.1.3')\n"
                "elif 'merge' in sys.argv:\n"
                + (" pass\n" if missing_profdata else " Path(sys.argv[sys.argv.index('-o')+1]).write_bytes(b'profdata')\n")
                + f"else: print({lcov!r} if '-format=lcov' in sys.argv else {json.dumps(document)!r})\n")
        for name in ("llvm-cov", "llvm-profdata"):
            (llvm / name).write_text(tool)
            (llvm / name).chmod(0o755)
        self.write_plan([self.case])
        def snapshot_files(path, recorder):
            return ("a" * 40, [snapshot]) if path == repo else ("b" * 40, [source])
        with patch.object(deep, "git_snapshot", side_effect=snapshot_files), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = deep.main(["--repo", str(repo), "--cov-build", str(build), "--llvm-bin", str(llvm),
                              "--plan", str(self.plan), "--out", str(out)])
        return code, out, json.loads((out / "provenance.json").read_text())

    def test_complete_collection_records_lcov_plan_and_snapshot_hashes(self):
        code, out, result = self.synthetic_collection()
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "completed")
        self.assertTrue(all(result["frozen_input_checks"].values()))
        replay = result["replays"][0]
        self.assertEqual(replay["lcov_sha256"], deep.sha256(out / replay["lcov_path"]))
        self.assertEqual(result["plan"]["sha256"], deep.sha256(self.plan))
        self.assertIn("project/source.snapshot.json", json.loads((out / "source-hashes.json").read_text()))
        self.assertEqual(json.loads((out / "manifest.json").read_text())["exports"][0]["label"], self.case["label"])

    def test_zero_exit_merge_without_profdata_is_incomplete(self):
        code, out, result = self.synthetic_collection(missing_profdata=True)
        self.assertEqual(code, 2)
        self.assertEqual(result["status"], "incomplete")
        self.assertIn("no complete profdata", result["error"])
        self.assertFalse((out / "manifest.json").exists())


if __name__ == "__main__":
    unittest.main()
