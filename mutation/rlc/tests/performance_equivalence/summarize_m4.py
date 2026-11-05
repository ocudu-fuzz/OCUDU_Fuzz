#!/usr/bin/env python3
"""Compare official M4 FA rates with local before/after runs; never replace M4 results."""
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import re
import sys

TARGETS = {
    "mac_ul_sch": "mac_ul_sch_pdu_fa_fuzzer",
    "rlc_um_data_sn6": "rlc_um_data_sn6_fa_fuzzer",
    "rlc_um_data_sn12": "rlc_um_data_sn12_fa_fuzzer",
    "rlc_am_data_sn12": "rlc_am_data_sn12_fa_fuzzer",
    "rlc_am_data_sn18": "rlc_am_data_sn18_fa_fuzzer",
    "rlc_am_status_sn12": "rlc_am_status_sn12_fa_fuzzer",
    "rlc_am_status_sn18": "rlc_am_status_sn18_fa_fuzzer",
}
LIBFUZZER = {"timeout": 5, "rss_limit_mb": 2048, "max_len": 4096, "len_control": 100}
EFFECTIVE_LIBFUZZER = {"timeout": 5, "rss_limit_mb": 2048, "max_len": 4096,
                      "extra_args": ["-len_control=100"]}
COLUMNS = ["target", "official_before", "local_before", "local_after",
           "local_vs_official_pct", "local_change_pct"]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def equal(actual, expected, label):
    require(type(actual) is type(expected) and actual == expected,
            f"{label}: expected {expected!r}, received {actual!r}")


def load_metrics(path):
    with path.open(newline="") as stream:
        reader = csv.DictReader(stream)
        required = {"arm", "rep", "seed", "target", "binary", "seed_corpus_sha256",
                    "exec_per_sec", "timing_invalid", "valid_ratio", "unique_crash", "unique_crash_new"}
        require(reader.fieldnames is not None and required <= set(reader.fieldnames),
                f"{path}: missing required CSV columns")
        require(len(reader.fieldnames) == len(set(reader.fieldnames)), f"{path}: duplicate CSV columns")
        selected = {}
        for row in reader:
            require(None not in row and all(value is not None for value in row.values()),
                    f"{path}: malformed CSV row")
            if row["arm"] != "field-aware":
                continue
            target = row["target"]
            require(target in TARGETS and target not in selected,
                    f"{path}: duplicate or unexpected FA target {target!r}")
            equal(row["rep"], "0", f"{path}/{target} rep")
            equal(row["seed"], "1000", f"{path}/{target} seed")
            equal(row["binary"], TARGETS[target], f"{path}/{target} binary")
            require(re.fullmatch(r"[0-9a-f]{64}", row["seed_corpus_sha256"]) is not None,
                    f"{path}/{target}: invalid seed corpus SHA256")
            require(row["timing_invalid"].strip().lower() in ("", "false"),
                    f"{path}/{target}: invalid timing: {row['timing_invalid']}")
            rate = float(row["exec_per_sec"])
            require(math.isfinite(rate) and rate > 0, f"{path}/{target}: exec/s must be positive and finite")
            if row["valid_ratio"]:
                valid = float(row["valid_ratio"])
                require(math.isfinite(valid) and 0 <= valid <= 1, f"{path}/{target}: invalid valid_ratio")
            selected[target] = row
    require(set(selected) == set(TARGETS), f"{path}: missing FA targets {sorted(set(TARGETS) - set(selected))}")
    return selected


def artifact(path):
    return {"path": str(path), "exists": path.is_file(),
            "sha256": sha256(path) if path.is_file() else None}


def load_local(directory):
    exp_path = directory / "experiment.json"
    exp = json.loads(exp_path.read_text())
    equal(exp.get("status"), "completed", f"{exp_path} status")
    equal(exp.get("budget"), {"seconds": 600}, f"{exp_path} budget")
    equal(exp.get("reps"), 1, f"{exp_path} reps")
    equal(exp.get("parallel_requested"), 4, f"{exp_path} parallel_requested")
    equal(exp.get("libfuzzer_requested"), LIBFUZZER, f"{exp_path} libfuzzer_requested")
    equal(exp.get("seed_rule", {}).get("base_seed"), 1000, f"{exp_path} base_seed")
    equal(exp.get("effective"), {"parallel": 4, "libfuzzer": EFFECTIVE_LIBFUZZER},
          f"{exp_path} effective settings")
    require(not exp.get("empty_seed_targets") and not exp.get("engine_default_differs"),
            f"{exp_path}: empty seeds or engine-default mismatch")
    cfg = exp.get("config", {})
    for name, expected in (("budget", {"seconds": 600}), ("reps", 1), ("parallel", 4),
                           ("base_seed", 1000), ("libfuzzer", LIBFUZZER)):
        equal(cfg.get(name), expected, f"{exp_path} config.{name}")
    equal(cfg.get("arms", {}).get("field-aware"), TARGETS, f"{exp_path} config FA target map")
    runs = exp.get("runs")
    require(isinstance(runs, list) and runs, f"{exp_path}: missing runs")
    for run in runs:
        equal(run.get("runner_exit"), 0, f"{exp_path} runner_exit")
        equal(run.get("rep"), 0, f"{exp_path} run rep")
        equal(run.get("seed"), 1000, f"{exp_path} run seed")
        equal(run.get("parallel"), 4, f"{exp_path} run parallel")
        equal(run.get("libfuzzer"), EFFECTIVE_LIBFUZZER, f"{exp_path} run libfuzzer")
        require(not run.get("salvaged_targets") and not run.get("truncated_targets"),
                f"{exp_path}: salvaged/truncated run")
    fa_runs = [run for run in runs if run.get("arm") == "field-aware"]
    require(len(fa_runs) == 1, f"{exp_path}: expected exactly one FA run")
    run = fa_runs[0]
    equal(run.get("targets"), TARGETS, f"{exp_path} run FA target map")
    metrics_path = directory / "metrics.csv"
    rows = load_metrics(metrics_path)
    for target, row in rows.items():
        equal(exp.get("seed_corpora", {}).get(target, {}).get("sha256"), row["seed_corpus_sha256"],
              f"{exp_path}/{target} seed metadata vs CSV")
    # Runner paths recorded inside Docker may differ from the mounted host paths.
    run_dir = directory / "field-aware/rep0"
    records_path = run_dir / "results.jsonl"
    records = [json.loads(line) for line in records_path.read_text().splitlines() if line.strip()] \
        if records_path.is_file() else []
    logs = {}
    for target, binary in TARGETS.items():
        target_records = [record for record in records if record.get("target") == binary]
        paths = sorted((run_dir / binary / "logs").glob("*.log"))
        logs[target] = {"directory": str(run_dir / binary / "logs"),
                        "files": [artifact(path) for path in paths], "run_records": target_records}
    source = {"metrics": artifact(metrics_path), "experiment_file": artifact(exp_path),
              "experiment": exp, "recorded_run_dir": run.get("run_dir"),
              "run_metadata": artifact(run_dir / "run.json"), "results": artifact(records_path),
              "logs": logs}
    return rows, source


def compare(official_path, before_dir, after_dir):
    official = load_metrics(official_path)
    before, before_source = load_local(before_dir)
    after, after_source = load_local(after_dir)
    comparisons, raw = [], {}
    for target in TARGETS:
        samples = {"official_before": official[target], "local_before": before[target],
                   "local_after": after[target]}
        hashes = {sample["seed_corpus_sha256"] for sample in samples.values()}
        require(len(hashes) == 1, f"{target}: official/before/after initial seed hashes differ")
        values = {name: float(sample["exec_per_sec"]) for name, sample in samples.items()}
        comparisons.append({"target": target, **values,
                            "local_vs_official_pct": (values["local_before"] / values["official_before"] - 1) * 100,
                            "local_change_pct": (values["local_after"] / values["local_before"] - 1) * 100})
        # Retain all CSV columns, including findings, valid ratio, timing and coverage.
        raw[target] = {name: [sample] for name, sample in samples.items()}
    return {
        "status": "validated", "scope": "Local M4-condition FA comparison; not an official M4 result",
        "metric": "exec_per_sec", "samples_per_target_per_column": 1,
        "conditions": {"budget_seconds": 600, "reps": 1, "parallel": 4, "seed": 1000,
                       "libfuzzer": LIBFUZZER, "initial_seed_hashes_match_all_three": True},
        "formulas": {"local_vs_official_pct": "100 * (local_before / official_before - 1)",
                     "local_change_pct": "100 * (local_after / local_before - 1)"},
        "sources": {"official_before": {"metrics": artifact(official_path),
                     "validation_scope": "CSV only; official experiment.json and raw logs were not supplied"},
                    "local_before": before_source, "local_after": after_source},
        "comparison": comparisons, "raw_samples": raw,
        "limitations": [
            "One run per target and column; no estimate of repeat-to-repeat variance or statistical significance.",
            "Official and local runs use different hosts. Matching listed settings does not prove environmental equivalence or establish an environmental cause for rate differences.",
            "Coverage-guided fuzzing evolves its corpus. Identical starting seeds and RNG seed do not prove identical executed inputs or paths.",
            "Exec/s includes the full runner/fuzzer workload; these numbers are not isolated mutation-core timings.",
            "Findings, valid ratios and available raw-log references are retained without interpreting zero findings as absence of bugs.",
            "This local comparison does not replace or revise the official M4 results.",
        ],
    }


def write_outputs(summary, output):
    output.mkdir(parents=True, exist_ok=False)
    (output / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    with (output / "comparison.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(summary["comparison"])
    lines = ["Local FA comparison — one run per target; not official M4 results", "",
             "Rates are exec/s. Percent columns use the formulas in summary.json.", "",
             "| Target | Official before | Local before | Local after | Local vs official change | Local before→after change |",
             "|---|---:|---:|---:|---:|---:|"]
    for row in summary["comparison"]:
        lines.append(f"| {row['target']} | {row['official_before']:,.0f} | {row['local_before']:,.0f} | "
                     f"{row['local_after']:,.0f} | {row['local_vs_official_pct']:+.2f}% | {row['local_change_pct']:+.2f}% |")
    lines += ["", *["- " + limitation for limitation in summary["limitations"]], ""]
    (output / "comparison.md").write_text("\n".join(lines))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--official", type=Path, required=True, help="Official M4 metrics.csv")
    parser.add_argument("--before", type=Path, required=True, help="Completed local before experiment directory")
    parser.add_argument("--after", type=Path, required=True, help="Completed local after experiment directory")
    parser.add_argument("--output", type=Path, required=True, help="New comparison output directory")
    args = parser.parse_args()
    summary = compare(args.official.resolve(), args.before.resolve(), args.after.resolve())
    write_outputs(summary, args.output.resolve())
    print(json.dumps({"status": summary["status"], "targets": len(summary["comparison"]),
                      "samples_per_target_per_column": 1, "output": str(args.output.resolve())}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError) as error:
        print(f"summarize_m4.py: {error}", file=sys.stderr)
        raise SystemExit(1)
