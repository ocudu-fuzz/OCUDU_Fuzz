"""Focused checks for scope, function identity and LLVM source attribution."""

import contextlib
import copy
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path


SPEC = importlib.util.spec_from_file_location("coverage_map_analyze", Path(__file__).with_name("analyze.py"))
analyze = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(analyze)
ROOT = "/build/third_party/ocudu"
SOURCE = ROOT + "/lib/rlc/rlc_um_pdu.h"


def metric(count=1, covered=1):
    return {"count": count, "covered": covered, "percent": covered * 100 / count if count else 0}


def file_record(filename=SOURCE, function_count=1, instantiations=1):
    return {"filename": filename, "segments": [[10, 1, 3, True, True, False]],
            "summary": {"lines": metric(3, 2), "branches": metric(2, 1),
                        "functions": metric(function_count, 1),
                        "instantiations": metric(instantiations, 1), "regions": metric(2, 1)}}


def function(name="_Z6parserv", count=3, filename=SOURCE):
    return {"name": name, "count": count, "filenames": [filename],
            "regions": [[10, 1, 20, 2, count, 0, 0, 0]], "branches": []}


def export(functions=None, files=None):
    return {"type": "llvm.coverage.json.export", "version": "2.0.1", "data": [{
        "files": files if files is not None else [file_record()],
        "functions": functions if functions is not None else [function()],
        "totals": {},
    }]}


class CoverageMapTests(unittest.TestCase):
    def parse(self, document, scope="lib/rlc"):
        return analyze.analyze_export(document, "baseline-um6", scope, ROOT)

    def test_zero_and_positive_counts_are_kept_per_instrumentation_record(self):
        result = self.parse(export([function(count=0), function("_Z5otherv", 9)]))
        self.assertEqual([row["execution_count"] for row in result["functions"]], [0, 9])
        self.assertEqual([row["executed"] for row in result["functions"]], [False, True])
        self.assertEqual(result["datasets"][0]["unexecuted_function_record_count"], 1)
        self.assertEqual(result["functions"][0]["regions"][0]["scoped_file"], "lib/rlc/rlc_um_pdu.h")

    def test_source_root_and_scope_are_exact_not_path_suffix_or_prefix(self):
        for filename in ["/elsewhere/ocudu/lib/rlc/rlc_um_pdu.h",
                         ROOT + "/lib/rlc_extra/rlc_um_pdu.h", ROOT + "/lib/rlc/../mac/x.cpp"]:
            with self.subTest(filename=filename), self.assertRaisesRegex(analyze.InputError, "no file summaries"):
                self.parse(export(files=[file_record(filename)]))

    def test_normalized_dot_paths_match_and_mac_scope_is_supported(self):
        filename = ROOT + "/lib/mac/../mac/mac.cpp"
        result = self.parse(export([function(filename=filename)], [file_record(filename)]), "lib/mac")
        self.assertEqual(result["functions"][0]["file"], "lib/mac/mac.cpp")

    def test_primary_header_is_not_filename_zero_when_zero_is_expanded(self):
        record = function()
        record["filenames"] = ["/usr/include/macros.h", SOURCE]
        record["regions"] = [
            [10, 1, 20, 2, 3, 1, 0, 0],
            [12, 1, 12, 8, 3, 1, 0, 1],  # expands filename 0, main view is 1
            [4, 1, 5, 2, 3, 0, 0, 0],
        ]
        row = self.parse(export([record]))["functions"][0]
        self.assertEqual(row["primary_file_id"], 1)
        self.assertEqual((row["start_line"], row["end_line"]), (10, 20))
        self.assertEqual(row["recorded_filenames"], record["filenames"])
        self.assertIsNone(row["regions"][2]["scoped_file"])

    def test_external_definition_referencing_scoped_macro_is_not_in_scope(self):
        outside = function("outside", 7, "/usr/include/outside.h")
        outside["filenames"].append(SOURCE)
        outside["regions"] += [[11, 1, 11, 5, 7, 0, 1, 1], [30, 1, 31, 2, 7, 1, 0, 0]]
        result = self.parse(export([outside, function()]))
        self.assertEqual([row["mangled_name"] for row in result["functions"]], ["_Z6parserv"])
        self.assertEqual(result["functions"][0]["record_index"], 1)

    def test_templates_and_duplicate_records_are_not_collapsed(self):
        records = [function("_Z3fooIiEvv", 2), function("_Z3fooIdEvv", 0), function("_Z3fooIiEvv", 2)]
        result = self.parse(export(records, [file_record(function_count=1, instantiations=3)]))
        dataset = result["datasets"][0]
        self.assertEqual(dataset["function_record_count"], 3)
        self.assertEqual(dataset["llvm_file_summary_sums"]["functions"]["count"], 1)
        self.assertEqual(dataset["llvm_file_summary_sums"]["instantiations"]["count"], 3)
        self.assertEqual(dataset["record_count_minus_llvm_function_count"], 2)
        self.assertEqual([row["same_name_location_records"] for row in result["functions"]], [2, 1, 2])
        self.assertEqual(len({row["record_id"] for row in result["functions"]}), 3)

    def test_multiple_data_objects_are_not_merged(self):
        document = export()
        document["data"].append(copy.deepcopy(document["data"][0]))
        result = self.parse(document)
        self.assertEqual(len(result["datasets"]), 2)
        self.assertEqual([row["data_index"] for row in result["functions"]], [0, 1])

    def test_summary_only_missing_functions_and_empty_data_fail(self):
        for document in [export(functions=[]), {"type": "llvm.coverage.json.export", "version": "2.0.1", "data": []}]:
            with self.subTest(document=document), self.assertRaises(analyze.InputError):
                self.parse(document)
        document = export()
        del document["data"][0]["functions"]
        with self.assertRaisesRegex(analyze.InputError, "functions"):
            self.parse(document)

    def test_negative_boolean_count_bad_region_or_summary_fail(self):
        for invalid in [-1, True, "0"]:
            with self.subTest(count=invalid), self.assertRaises(analyze.InputError):
                self.parse(export([function(count=invalid)]))
        for region in [[1, 2], [10, 1, 20, 1, 0, 9, 0, 0], [20, 1, 10, 1, 0, 0, 0, 0]]:
            record = function()
            record["regions"] = [region]
            with self.subTest(region=region), self.assertRaises(analyze.InputError):
                self.parse(export([record]))
        document = export()
        document["data"][0]["files"][0]["summary"]["lines"]["covered"] = 10
        with self.assertRaisesRegex(analyze.InputError, "covered exceeds"):
            self.parse(document)

    def test_missing_summary_for_scoped_definition_fails(self):
        document = export([function(filename=ROOT + "/lib/rlc/another.h")])
        with self.assertRaisesRegex(analyze.InputError, "no file summary"):
            self.parse(document)

    def test_manifest_paths_and_csv_json_output_preserve_record_names(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "one.json").write_text(json.dumps(export([function("_Z3fooIiEvv", 0)])))
            (root / "manifest.json").write_text(json.dumps({"source_root": ROOT, "exports": [
                {"label": "one", "path": "one.json", "scope": "lib/rlc"}]}))
            output = root / "new-output"
            with contextlib.redirect_stdout(io.StringIO()):
                code = analyze.main(["--manifest", str(root / "manifest.json"), "--output", str(output)])
            self.assertEqual(code, 0)
            report = json.loads((output / "report.json").read_text())
            self.assertEqual(report["functions"][0]["mangled_name"], "_Z3fooIiEvv")
            self.assertEqual(len(report["inputs"][0]["sha256"]), 64)
            self.assertIn("_Z3fooIiEvv", (output / "unexecuted-functions.csv").read_text())
            self.assertEqual(json.loads((output / "unexecuted-functions.json").read_text())["record_count"], 1)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(analyze.main(["--manifest", str(root / "manifest.json"), "--output", str(output)]), 2)

    def test_empty_or_malformed_file_does_not_create_success_artifact(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for value in ["", "not JSON", '{"data":NaN}', json.dumps(export(files=[]))]:
                (root / "bad.json").write_text(value)
                output = root / "output"
                with contextlib.redirect_stderr(io.StringIO()):
                    code = analyze.main(["--export", str(root / "bad.json"), "--label", "bad", "--scope", "lib/rlc",
                                         "--source-root", ROOT, "--output", str(output)])
                self.assertEqual(code, 2)
                self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
