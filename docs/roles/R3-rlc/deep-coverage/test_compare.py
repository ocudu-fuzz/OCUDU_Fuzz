"""Exact-file denominators, empty controls and immutable replay evidence."""
import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("deep_compare", Path(__file__).with_name("compare.py"))
compare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare)
PARSER, ENTITY, ROOT = "lib/rlc/parser.h", "lib/rlc/entity.cpp", "/recorded/ocudu"


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.replay = self.root / "replay"
        (self.replay / "exports").mkdir(parents=True)
        self.plan_path, self.out = self.root / "plan.json", self.root / "result"
        self.plan = {"schema": "r3-deep-comparison/v1", "comparisons": [
            {"label": "parser", "before": "before", "after": "after", "files": [PARSER], "description": "parser"}],
            "entities": [{"label": "entity", "control": "control", "case": "case", "file": ENTITY,
                          "description": "input after empty control"}]}
        self.fixture({"before": {PARSER: {1: 2, 2: 0, 3: 1}}, "after": {PARSER: {2: 1, 3: 0, 4: 1, 5: 0}},
                      "control": {ENTITY: {10: 1, 11: 0, 12: 0}}, "case": {ENTITY: {10: 9, 11: 2, 12: 0}}})

    def save(self, path, data):
        path.write_text(json.dumps(data), encoding="utf-8")

    def fixture(self, datasets):
        manifest = {"source_root": ROOT, "exports": []}
        provenance = {"schema": "r3-deep-coverage-collection/v1", "status": "completed", "source_root": ROOT,
            "frozen_input_checks": {key: True for key in ("sources_unchanged", "build_metadata_unchanged",
                "binaries_unchanged", "corpora_unchanged", "plan_unchanged")},
            "tool_versions": {tool: "LLVM version 18.1.3" for tool in ("llvm-cov", "llvm-profdata")},
            "replays": [], "cases": []}
        report = {"schema": "r3-coverage-map/v1", "inputs": [], "files": []}
        for label, files in datasets.items():
            rows, functions, lcov = [], [], []
            for filename, counts in files.items():
                absolute, covered = ROOT + "/" + filename, sum(n > 0 for n in counts.values())
                metric = {"count": len(counts), "covered": covered, "percent": covered / len(counts) * 100}
                rows.append({"filename": absolute, "segments": [],
                             "summary": {key: metric for key in compare.analyzer.METRICS}})
                functions.append({"name": filename, "count": sum(counts.values()), "filenames": [absolute],
                                  "regions": [[min(counts), 1, max(counts), 10, sum(counts.values()), 0, 0, 0]]})
                lcov.extend(["SF:" + absolute, *(f"DA:{line},{n}" for line, n in counts.items()), "end_of_record"])
            export = {"type": "llvm.coverage.json.export", "version": "2.0.1",
                      "data": [{"files": rows, "functions": functions}]}
            path, info = f"exports/{label}.json", f"exports/{label}.info"
            self.save(self.replay / path, export)
            (self.replay / info).write_text("\n".join(lcov) + "\n")
            manifest["exports"].append({"label": label, "path": path, "scope": "lib/rlc"})
            provenance["replays"].append({"label": label, "scope": "lib/rlc", "binary":
                "entity" if label in ("control", "case") else label, "export_sha256": compare.digest(self.replay / path),
                "lcov_path": info, "lcov_sha256": compare.digest(self.replay / info)})
            provenance["cases"].append({"label": label, "inputs": [{"size": 0 if label == "control" else 1,
                "sha256": compare.hashlib.sha256(b"" if label == "control" else b"x").hexdigest()}]})
            report["inputs"].append({"label": label, "scope": "lib/rlc", "source_root": ROOT,
                                     "sha256": compare.digest(self.replay / path)})
            report["files"].extend(compare.analyzer.analyze_export(export, label, "lib/rlc", ROOT)["files"])
        self.save(self.replay / "manifest.json", manifest)
        self.save(self.replay / "source-hashes.json", {"ocudu/lib/rlc/parser.h": "source hash"})
        provenance["manifest_sha256"] = compare.digest(self.replay / "manifest.json")
        provenance["source_hashes_sha256"] = compare.digest(self.replay / "source-hashes.json")
        self.save(self.replay / "provenance.json", provenance)
        self.report_path = self.root / "report.json"
        self.save(self.report_path, report)

    def run_compare(self, *extra):
        self.save(self.plan_path, self.plan)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return compare.main(["--replay-dir", str(self.replay), "--plan", str(self.plan_path),
                                 "--out", str(self.out), *extra])

    def test_intersection_and_distinct_llvm_denominators(self):
        self.assertEqual(self.run_compare("--report", str(self.report_path)), 0)
        report = json.loads((self.out / "comparison.json").read_text())
        row = report["comparisons"][0]
        self.assertEqual((row["common_instrumented"], row["common_before_covered"], row["common_after_covered"]), (2, 1, 1))
        self.assertEqual(row["new_covered_lines"], [2])
        self.assertEqual(row["lost_covered_lines"], [3])
        self.assertEqual(row["before_only_instrumented_lines"], [1])
        self.assertEqual(row["after_only_instrumented_lines"], [4, 5])
        self.assertEqual(row["before"]["llvm_summary"]["lines"]["count"], 3)
        self.assertEqual(row["after"]["llvm_summary"]["lines"]["count"], 4)
        self.assertIn("instantiations", row["after"]["llvm_summary"])
        self.assertEqual(report["input_sha256"]["analyzer_report"], compare.digest(self.report_path))
        self.assertIn("before_llvm_lines_count", (self.out / "comparisons.csv").read_text())

    def test_empty_control_already_covered_lines_are_not_new(self):
        self.assertEqual(self.run_compare(), 0)
        row = json.loads((self.out / "comparison.json").read_text())["entities"][0]
        self.assertEqual(row["additional_covered_lines"], [11])
        self.assertEqual(row["additional_covered"], 1)
        self.assertEqual((row["before"]["covered"], row["after"]["covered"], row["after"]["instrumented"]), (1, 2, 3))

    def test_absent_file_is_null_not_zero_percent(self):
        self.plan["comparisons"][0].update(after="case", files=[ENTITY])
        self.assertEqual(self.run_compare(), 0)
        row = json.loads((self.out / "comparison.json").read_text())["comparisons"][0]
        self.assertEqual(row["before"]["status"], "absent")
        for value in (row["before"]["percent"], row["common_instrumented"], row["new_covered_lines"]):
            self.assertIsNone(value)
        self.assertEqual(row["after_only_instrumented_lines"], [10, 11, 12])

    def test_duplicate_zero_external_paths_and_file_identity(self):
        path = self.root / "sample.info"
        path.write_text(f"SF:{ROOT}/lib/rlc/sub/../a.cpp\nDA:1,0\nDA:1,3\nDA:2,0\nend_of_record\n"
                        f"SF:{ROOT}/lib/rlc/a.cpp\nDA:1,4\nend_of_record\n"
                        f"SF:{ROOT}/lib/rlc/b.cpp\nDA:1,0\nend_of_record\n"
                        "SF:/external/lib/rlc/a.cpp\nDA:2,999\nend_of_record\n"
                        f"SF:{ROOT}/lib/rlc/../../../outside.cpp\nDA:3,999\nend_of_record\n")
        self.assertEqual(compare.read_lcov(path, ROOT), {"lib/rlc/a.cpp": {1: 7, 2: 0}, "lib/rlc/b.cpp": {1: 0}})

    def test_same_line_in_another_file_does_not_cancel_loss(self):
        self.fixture({"before": {PARSER: {10: 1}, ENTITY: {10: 0}},
                      "after": {PARSER: {10: 0}, ENTITY: {10: 1}}})
        self.plan["entities"] = []
        self.assertEqual(self.run_compare(), 0)
        row = json.loads((self.out / "comparison.json").read_text())["comparisons"][0]
        self.assertEqual(row["lost_covered_lines"], [10])
        self.assertEqual(row["new_covered_lines"], [])

    def test_existing_output_and_bad_plan_do_not_write(self):
        self.out.mkdir()
        (self.out / "keep").write_text("old")
        self.assertEqual(self.run_compare(), 2)
        self.assertEqual((self.out / "keep").read_text(), "old")
        (self.out / "keep").unlink()
        self.out.rmdir()
        for changes in ({"before": "unknown"}, {"files": ["lib/rlc/../mac/x.cpp"]}, {"files": [PARSER, PARSER]}):
            original = dict(self.plan["comparisons"][0])
            self.plan["comparisons"][0].update(changes)
            self.assertEqual(self.run_compare(), 2)
            self.assertFalse(self.out.exists())
            self.plan["comparisons"][0] = original

    def test_changed_artifact_or_report_is_rejected(self):
        for name in ("exports/before.info", "exports/before.json", "manifest.json", "source-hashes.json"):
            path = self.replay / name
            old = path.read_bytes()
            path.write_bytes(old + b" ")
            self.assertEqual(self.run_compare(), 2, name)
            self.assertFalse(self.out.exists())
            path.write_bytes(old)
        report = json.loads(self.report_path.read_text())
        report["files"][0]["lines_count"] += 1
        self.save(self.report_path, report)
        self.assertEqual(self.run_compare("--report", str(self.report_path)), 2)
        self.assertFalse(self.out.exists())

    def test_incomplete_wrong_root_llvm_and_nonempty_control_rejected(self):
        path = self.replay / "provenance.json"
        original = path.read_text()
        for change in (lambda p: p.update(status="incomplete"), lambda p: p.update(source_root="/other"),
                       lambda p: p.update(manifest_sha256=None),
                       lambda p: p["tool_versions"].update({"llvm-cov": "LLVM version 19.1.0"}),
                       lambda p: p["frozen_input_checks"].update(sources_unchanged=False),
                       lambda p: p["cases"][2]["inputs"][0].update(size=1)):
            data = json.loads(original)
            change(data)
            self.save(path, data)
            self.assertEqual(self.run_compare(), 2)
            self.assertFalse(self.out.exists())
        path.write_text(original)

    def test_truncated_or_negative_lcov_fails(self):
        path = self.root / "broken.info"
        for body in (f"SF:{ROOT}/{PARSER}\nDA:1,1\n", f"SF:{ROOT}/{PARSER}\nDA:1,-1\nend_of_record\n"):
            path.write_text(body)
            with self.assertRaises(compare.InputError):
                compare.read_lcov(path, ROOT)


if __name__ == "__main__":
    unittest.main()
