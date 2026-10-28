"""Regression checks for stackless findings and incomplete crash observations."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import metrics

ROOT = Path(__file__).resolve().parent.parent


class MetricsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def record(self, finding=False, known=None, stack="hash", elapsed=600):
        return {"target": "rlc_status_fuzzer", "segment": 0,
                "class": "sanitizer" if finding else "ok",
                "kind": "asan:heap-buffer-overflow" if finding else None,
                "stack_hash": stack if finding else None, "known": known, "valid": None,
                "stats": {"execs": 100}, "cases_total": 100,
                "duration_s": elapsed, "elapsed_s": elapsed,
                "frames": ["parser@source.cpp:10"] if stack and finding else []}

    def run_directory(self, name, records):
        directory = self.base / name
        directory.mkdir()
        (directory / "results.jsonl").write_text("\n".join(json.dumps(r) for r in records))
        (directory / "summary.json").write_text(json.dumps([{"target": "rlc_status_fuzzer", "cov": 10}]))
        return directory

    def experiment_directory(self, records):
        runs = []
        for rep, record in enumerate(records):
            directory = self.run_directory("run%d" % rep, [record])
            runs.append({"arm": "baseline", "rep": rep, "run_dir": str(directory),
                         "targets": {"status12": "rlc_status_fuzzer"}})
        (self.base / "experiment.json").write_text(json.dumps({"name": "observations", "reps": len(runs), "runs": runs}))
        return self.base

    def test_stackless_and_symbolized_findings_can_be_reported_together(self):
        stackless = self.record(finding=True, stack=None, elapsed=5)
        stackless.update(kind="libfuzzer:timeout", **{"class": "timeout"})
        symbolized = self.record(finding=True, elapsed=10)
        symbolized["segment"] = 1
        directory = self.run_directory("mixed", [stackless, symbolized])
        result = metrics.run_metrics(directory)["rlc_status_fuzzer"]
        self.assertEqual(result["unique_crash_new"], 2)
        self.assertEqual(len(result["new_findings"]), 2)
        self.assertIn(None, [finding[0] for finding in result["new_findings"]])

    def test_one_discovery_in_five_keeps_four_non_discoveries_visible(self):
        directory = self.experiment_directory([self.record(finding=True, elapsed=10)] + [self.record() for _ in range(4)])
        result = metrics.experiment_metrics(directory)
        stats = result["aggregated"]["baseline"]["status12"]["first_crash_s"]
        self.assertEqual(stats, {"mean": 10, "stdev": 0.0, "n": 1})
        obs = result["observations"]["baseline"]["status12"]
        self.assertEqual(obs["runs"], 5)
        self.assertEqual(obs["first_crash"], {"found": 1, "not_found": 4})
        self.assertEqual([row["wall_s"] for row in result["rows"]], [10, 600, 600, 600, 600])
        markdown = metrics.markdown_experiment(result)
        self.assertIn("1 / 4", markdown)
        self.assertIn("D18 ⑦", markdown)

    def test_no_discoveries_remain_null_instead_of_zero_or_budget(self):
        result = metrics.experiment_metrics(self.experiment_directory([self.record(), self.record()]))
        stats = result["aggregated"]["baseline"]["status12"]["first_crash_s"]
        self.assertEqual(stats, {"mean": None, "stdev": None, "n": 0})
        self.assertEqual(result["observations"]["baseline"]["status12"]["first_crash"], {"found": 0, "not_found": 2})

    def test_known_findings_are_distinct_from_new_discoveries(self):
        result = metrics.experiment_metrics(self.experiment_directory([
            self.record(finding=True, known="KNOWN", elapsed=5),
            self.record(finding=True, elapsed=10), self.record()]))
        obs = result["observations"]["baseline"]["status12"]
        self.assertEqual(obs["first_crash"], {"found": 2, "not_found": 1})
        self.assertEqual(obs["first_new_crash"], {"found": 1, "not_found": 2})

    def cut(self, elapsed, exit_code=124):
        record = self.record(finding=True, stack=None, elapsed=elapsed)
        record.update(timing_valid=False, exit_code=exit_code,
                      warnings=["report_despite_kill: exit %d after '…'" % exit_code])
        return record

    def test_cut_report_is_counted_but_has_no_time(self):
        result = metrics.run_metrics(self.run_directory("cut", [self.cut(630)]))["rlc_status_fuzzer"]
        self.assertEqual((result["unique_crash"], result["crash_found"]), (1, True))
        self.assertEqual((result["first_crash_s"], result["first_new_crash_s"], result["exec_per_sec"]), (None, None, None))
        self.assertIn("report_despite_kill", result["timing_invalid"])
        self.assertEqual(result["wall_s"], 630)

    def test_earlier_timed_finding_keeps_its_time(self):
        timed = self.record(finding=True, elapsed=5)
        cut = self.cut(630)
        cut["segment"] = 1
        result = metrics.run_metrics(self.run_directory("mixed-cut", [timed, cut]))["rlc_status_fuzzer"]
        self.assertEqual(result["first_crash_s"], 5)
        self.assertIsNone(result["exec_per_sec"])  # the run's wall clock includes the hang

    def test_cut_runs_are_left_out_of_time_aggregates(self):
        result = metrics.experiment_metrics(self.experiment_directory([self.record(finding=True, elapsed=10),
                                                                       self.cut(630)]))
        self.assertEqual(result["aggregated"]["baseline"]["status12"]["first_crash_s"], {"mean": 10, "stdev": 0.0, "n": 1})
        self.assertEqual(result["observations"]["baseline"]["status12"]["first_crash"], {"found": 2, "not_found": 0})
        self.assertIn("절단된 캠페인", metrics.markdown_experiment(result))

    def test_truncated_campaigns_are_flagged_in_metrics_and_markdown(self):
        result = metrics.experiment_metrics(self.experiment_directory([self.record(finding=True, elapsed=10),
                                                                       self.cut(630)]))
        self.assertEqual(result["truncated"], [{"arm": "baseline", "target": "status12"}])
        markdown = metrics.markdown_experiment(result)
        self.assertIn("`status12` ⚠절단", markdown)
        self.assertIn("비교 통계에 쓰지 말 것", markdown)
        self.base = self.base / "clean"
        self.base.mkdir()
        clean = metrics.experiment_metrics(self.experiment_directory([self.record(finding=True, elapsed=10)]))
        self.assertEqual(clean["truncated"], [])
        self.assertNotIn("⚠절단", metrics.markdown_experiment(clean))

    def test_kill_9_is_time_invalid_but_not_a_truncated_campaign(self):
        for code in (-9, 137):
            with self.subTest(code=code):
                directory = self.run_directory("kill%d" % code, [self.cut(30, code)])
                result = metrics.run_metrics(directory)["rlc_status_fuzzer"]
                self.assertEqual((result["first_crash_s"], result["exec_per_sec"]), (None, None))
                self.assertFalse(result["truncated"])
                self.assertIn("restarted", result["timing_invalid"])
                self.assertTrue(metrics.run_metrics(self.run_directory("k%d" % code, [self.cut(30, 124)]))
                                ["rlc_status_fuzzer"]["truncated"])

    def test_markdown_marks_only_truncated_cells_and_lists_kill_9_separately(self):
        self.base = self.base / "e9"
        self.base.mkdir()
        result = metrics.experiment_metrics(self.experiment_directory([self.record(finding=True, elapsed=10),
                                                                       self.cut(30, -9)]))
        self.assertEqual(result["truncated"], [])
        markdown = metrics.markdown_experiment(result)
        self.assertNotIn("⚠절단", markdown)
        self.assertIn("시간 지표 무효", markdown)
        self.assertNotIn("절단된 캠페인", markdown)
        self.assertEqual(result["aggregated"]["baseline"]["status12"]["first_crash_s"], {"mean": 10, "stdev": 0.0, "n": 1})

    def test_records_without_the_field_stay_valid(self):
        result = metrics.run_metrics(self.run_directory("old", [self.record(finding=True, elapsed=7)]))["rlc_status_fuzzer"]
        self.assertEqual((result["first_crash_s"], result["timing_invalid"]), (7, None))
        self.assertIsNotNone(result["exec_per_sec"])

    def seeded_experiment(self, with_seed=True):
        runs = []
        for rep in range(2):
            record = self.record(finding=rep == 0, elapsed=10)
            if with_seed:
                record["seed"] = 1000 + 1000000 * rep
            directory = self.run_directory("seeded%d" % rep, [record])
            run = {"arm": "baseline", "rep": rep, "run_dir": str(directory), "targets": {"status12": "rlc_status_fuzzer"}}
            if with_seed:
                run["seed"] = 1000 + 1000000 * rep
            runs.append(run)
        exp = {"name": "seeded", "reps": 2, "runs": runs}
        if with_seed:
            exp["seed_corpora"] = {"status12": {"sha256": "ab" * 32}}
        (self.base / "experiment.json").write_text(json.dumps(exp))
        return self.base

    def test_seed_and_seed_corpus_hash_are_in_json_csv_and_markdown(self):
        self.seeded_experiment()
        p = subprocess.run([sys.executable, str(ROOT / "runner/metrics.py"), str(self.base)],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 0, p.stderr)
        with (self.base / "metrics.csv").open() as stream:
            reader = csv.DictReader(stream)
            rows = list(reader)
        self.assertEqual(reader.fieldnames[:3], ["arm", "rep", "seed"])
        self.assertEqual([row["seed"] for row in rows], ["1000", "1001000"])
        self.assertEqual({row["seed_corpus_sha256"] for row in rows}, {"ab" * 32})
        result = json.loads((self.base / "metrics.json").read_text())
        self.assertEqual([r["seed"] for r in result["rows"]], [1000, 1001000])
        markdown = (self.base / "metrics.md").read_text()
        self.assertIn("rep0 = 1000, rep1 = 1001000", markdown)
        self.assertIn("abababababab", markdown)

    def test_older_experiments_without_seeds_still_produce_blank_columns(self):
        self.seeded_experiment(with_seed=False)
        result = metrics.experiment_metrics(self.base)
        self.assertEqual({r["seed"] for r in result["rows"]}, {None})
        self.assertNotIn("재현 정보", metrics.markdown_experiment(result))

    def test_single_run_reports_the_first_segment_seed(self):
        record = self.record(elapsed=5)
        record["seed"] = 77
        directory = self.run_directory("single", [record])
        self.assertEqual(metrics.run_metrics(directory)["rlc_status_fuzzer"]["seed"], 77)
        p = subprocess.run([sys.executable, str(ROOT / "runner/metrics.py"), str(directory)],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("| `rlc_status_fuzzer` | 77 |", (directory / "metrics.md").read_text())

    def with_mutation(self, record, calls, fallback):
        record["mutation"] = {"calls": calls, "fallback": fallback, "ratio": round(fallback / calls, 4)}
        return record

    def test_fallback_ratio_sums_segments_and_is_empty_when_not_reported(self):
        first = self.with_mutation(self.record(), 100, 25)
        second = self.record()
        second["segment"] = 1
        self.with_mutation(second, 300, 75)
        result = metrics.run_metrics(self.run_directory("fb", [first, second]))["rlc_status_fuzzer"]
        self.assertEqual((result["fallback_ratio"], result["mutate_calls"]), (0.25, 400))
        silent = metrics.run_metrics(self.run_directory("nofb", [self.record()]))["rlc_status_fuzzer"]
        self.assertEqual((silent["fallback_ratio"], silent["mutate_calls"]), (None, None))   # not 0

    def test_baseline_arm_has_a_blank_fallback_column_and_the_aware_arm_a_value(self):
        runs, expected = [], {}
        for arm in ("baseline", "field-aware"):
            record = self.record(elapsed=5)
            if arm == "field-aware":
                self.with_mutation(record, 1000, 40)
            directory = self.run_directory("arm-" + arm, [record])
            runs.append({"arm": arm, "rep": 0, "run_dir": str(directory), "targets": {"status12": "rlc_status_fuzzer"}})
        (self.base / "experiment.json").write_text(json.dumps({"name": "fb", "reps": 1, "runs": runs}))
        p = subprocess.run([sys.executable, str(ROOT / "runner/metrics.py"), str(self.base)],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 0, p.stderr)
        with (self.base / "metrics.csv").open() as stream:
            rows = {r["arm"]: r for r in csv.DictReader(stream)}
        self.assertEqual(rows["baseline"]["fallback_ratio"], "")
        self.assertEqual(rows["field-aware"]["fallback_ratio"], "0.04")
        result = json.loads((self.base / "metrics.json").read_text())
        self.assertNotIn("fallback_ratio", result["delta"]["field-aware"]["status12"])   # not a delta column
        self.assertIn("fallback ratio", (self.base / "metrics.md").read_text())

    def test_first_new_crash_is_reported_as_found_k_of_n_and_median(self):
        records = [self.record(finding=True, elapsed=10), self.record(finding=True, elapsed=30),
                   self.record(finding=True, known="KNOWN", elapsed=2), self.record(), self.record()]
        result = metrics.experiment_metrics(self.experiment_directory(records))
        obs = result["observations"]["baseline"]["status12"]
        self.assertEqual(obs["first_new_crash"], {"found": 2, "not_found": 3})
        self.assertEqual(obs["first_new_crash_median_s"], 20)           # runs 10 and 30; known-only run excluded
        self.assertEqual(obs["first_crash_median_s"], 10)               # reference: known included (2, 10, 30)
        markdown = metrics.markdown_experiment(result)
        self.assertIn("첫 신규 crash: 발견 k/n · 중앙값 (s)", markdown)
        self.assertIn("| 2/5 · 20.00 | 10.00 |", markdown)

    def test_median_covers_only_runs_with_a_time_value_and_says_so(self):
        timed = self.record(finding=True, elapsed=10)
        untimed = self.record(finding=True, elapsed=30)
        untimed["elapsed_s"] = None                                  # found a crash, time unknown
        result = metrics.experiment_metrics(self.experiment_directory([timed, untimed, self.record()]))
        obs = result["observations"]["baseline"]["status12"]
        self.assertEqual(obs["first_new_crash"]["found"], 2)
        self.assertEqual((obs["first_new_crash_timed"], obs["first_crash_timed"]), (1, 1))
        self.assertEqual(obs["first_new_crash_median_s"], 10)
        markdown = metrics.markdown_experiment(result)
        self.assertIn("2/3 · 10.00 (시간 확인 1) ⚠", markdown)
        self.assertIn("10.00 (시간 확인 1/2) ⚠", markdown)

    def test_normal_and_cut_runs_show_k_of_n_median_and_truncation_markers(self):
        result = metrics.experiment_metrics(self.experiment_directory([self.record(finding=True, elapsed=10),
                                                                       self.cut(630)]))
        obs = result["observations"]["baseline"]["status12"]
        self.assertEqual((obs["first_new_crash"]["found"], obs["first_new_crash_timed"]), (2, 1))
        markdown = metrics.markdown_experiment(result)
        self.assertIn("2/2 · 10.00 (시간 확인 1) ⚠", markdown)      # found 2/2, median of the one timed run
        self.assertIn("10.00 (시간 확인 1/2) ⚠", markdown)          # reference column (known included)
        self.assertIn("`status12` ⚠절단", markdown)
        self.assertIn("중앙값의 m(시간 확인)에는 빠지므로", markdown)
        self.assertIn("D18 ⑥ 클래스 구분은 아직 미반영", markdown)

    def test_fully_timed_median_has_no_warning(self):
        result = metrics.experiment_metrics(self.experiment_directory([self.record(finding=True, elapsed=10), self.record()]))
        markdown = metrics.markdown_experiment(result)
        self.assertIn("| 1/2 · 10.00 | 10.00 |", markdown)
        self.assertNotIn("⚠", markdown)

    def test_markdown_title_and_seed_statement_are_accurate(self):
        self.seeded_experiment()
        result = metrics.experiment_metrics(self.base)
        markdown = metrics.markdown_experiment(result)
        self.assertNotIn("(평균 ± 표준편차)", markdown.splitlines()[0])
        self.assertIn("첫 crash 는 발견 k/n · 중앙값", markdown.splitlines()[0])
        self.assertIn("rep 안에서 모든 arm 동일", markdown)
        # two arms with different seeds in the same rep: the claim must not be made
        result["rows"].append(dict(result["rows"][0], arm="field-aware", seed=999))
        self.assertIn("rep 안에서 arm 마다 seed 가 다름", metrics.markdown_experiment(result))

    def test_csv_has_the_denominator_column_and_single_run_has_a_corpus_hash(self):
        record = self.with_mutation(self.record(), 50, 5)
        record["seed"], record["seed_corpus_sha256"] = 5, "cd" * 32
        directory = self.run_directory("single2", [record])
        p = subprocess.run([sys.executable, str(ROOT / "runner/metrics.py"), str(directory)],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 0, p.stderr)
        with (directory / "metrics.csv").open() as stream:
            row = next(csv.DictReader(stream))
        self.assertEqual((row["mutate_calls"], row["fallback_ratio"], row["seed_corpus_sha256"]), ("50", "0.1", "cd" * 32))
        self.assertIn("| 0.100 |", (directory / "metrics.md").read_text())          # markdown_run fallback column

    def test_no_discovery_gives_blank_median_not_zero(self):
        result = metrics.experiment_metrics(self.experiment_directory([self.record(), self.record()]))
        obs = result["observations"]["baseline"]["status12"]
        self.assertEqual((obs["first_new_crash_median_s"], obs["first_crash_median_s"]), (None, None))
        self.assertIn("| 0/2 · – | – |", metrics.markdown_experiment(result))

    def test_cli_writes_outcomes_and_observation_time_to_csv(self):
        self.experiment_directory([self.record(finding=True, elapsed=10), self.record()])
        p = subprocess.run([sys.executable, str(ROOT / "runner/metrics.py"), str(self.base)],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 0, p.stderr)
        with (self.base / "metrics.csv").open() as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual([row["crash_found"] for row in rows], ["True", "False"])
        self.assertEqual([float(row["wall_s"]) for row in rows], [10, 600])
        self.assertTrue((self.base / "metrics.json").is_file())
        self.assertTrue((self.base / "metrics.md").is_file())


if __name__ == "__main__":
    unittest.main()
