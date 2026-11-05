#!/usr/bin/env python3
"""Compare local RLC baseline, original FA and optimized FA in one balanced batch."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import time

sys.dont_write_bytecode = True
import benchmark_fuzzer as common
from benchmark_fuzzer import ERROR, manifest, manifest_hash, sanitizer_environment, save, sha

TARGETS = ("rlc_am_status_sn12", "rlc_am_status_sn18", "rlc_um_data_sn6",
           "rlc_um_data_sn12", "rlc_am_data_sn12", "rlc_am_data_sn18")
ARMS = ("baseline", "original_fa", "optimized_fa")
ORDERS = tuple(ARMS[i:] + ARMS[:i] for i in range(3))


def aggregate(trials, targets=TARGETS):
    result = {}
    for target in targets:
        rows = [r for r in trials if r["target"] == target and not r["errors"]]
        by_arm = {arm: [r for r in rows if r["arm"] == arm] for arm in ARMS}
        arms = {}
        for arm, values in by_arm.items():
            rates = [r["exec_per_wall_s"] for r in values]
            reported = [r["reported_average_exec_per_sec"] for r in values]
            arms[arm] = {"samples": len(values), "exec_per_wall_s": rates,
                         "reported_average_exec_per_sec": reported}
            if rates:
                arms[arm].update(median_exec_per_wall_s=statistics.median(rates),
                                 range_exec_per_wall_s=[min(rates), max(rates)])
        summary = {"arms": arms, "paired": []}
        if len({len(v) for v in by_arm.values()}) == 1 and by_arm["baseline"]:
            base, old, new = [arms[arm]["median_exec_per_wall_s"] for arm in ARMS]
            summary["median_ratios"] = {
                "original_fa_pct_of_baseline": old / base * 100,
                "optimized_fa_pct_of_baseline": new / base * 100,
                "optimized_vs_original_change_pct": (new / old - 1) * 100}
        for rep in sorted({r["rep"] for r in rows}):
            triplet = {r["arm"]: r for r in rows if r["rep"] == rep}
            if set(triplet) != set(ARMS):
                continue
            if len({r["seed_manifest_sha256"] for r in triplet.values()}) != 1:
                raise RuntimeError("Starting seeds differ inside a triplet")
            base, old, new = [triplet[arm]["exec_per_wall_s"] for arm in ARMS]
            summary["paired"].append({"rep": rep,
                "original_fa_pct_of_baseline": old / base * 100,
                "optimized_fa_pct_of_baseline": new / base * 100,
                "optimized_vs_original_change_pct": (new / old - 1) * 100})
        summary["complete_triplets"] = len(summary["paired"])
        if summary["paired"]:
            summary["paired_ranges"] = {}
            for key in ("original_fa_pct_of_baseline", "optimized_fa_pct_of_baseline",
                        "optimized_vs_original_change_pct"):
                values = [r[key] for r in summary["paired"]]
                summary["paired_ranges"][key] = {"min": min(values), "max": max(values),
                                                 "median": statistics.median(values)}
        result[target] = summary
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True, help="Original baseline and FA binaries")
    parser.add_argument("--optimized", type=Path, required=True, help="Optimized FA binaries")
    parser.add_argument("--seeds", type=Path, required=True, help="Frozen official corpus/rlc directory")
    parser.add_argument("--sanitizer-env", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="New directory outside all inputs")
    parser.add_argument("--seconds", type=int, default=15)
    parser.add_argument("--repetitions", type=int, default=3, help="Multiple of 3, from 3 to 30")
    parser.add_argument("--cpu", type=int, default=0)
    parser.add_argument("--targets", nargs="+", choices=TARGETS, default=TARGETS,
                        help="Profiles to compare; defaults to all six RLC profiles")
    parser.add_argument("--build-metadata", type=Path,
                        help="Optional optimized build JSON with source_sha256 and output_sha256")
    parser.add_argument("--dry-run", action="store_true", help="Validate and print plan; run nothing and write nothing")
    args = parser.parse_args()
    if len(set(args.targets)) != len(args.targets):
        parser.error("targets must not contain duplicates")
    if args.seconds < 1 or not 3 <= args.repetitions <= 30 or args.repetitions % 3 or args.cpu < 0:
        parser.error("seconds positive, repetitions a multiple of 3 in 3..30, cpu nonnegative")
    original, optimized, seeds = [p.resolve(strict=True) for p in (args.original, args.optimized, args.seeds)]
    sanitizer_file = args.sanitizer_env.resolve(strict=True)
    output = args.output.resolve()
    if output.exists():
        raise ValueError("Output must not already exist")
    for source in (original, optimized, seeds):
        if not source.is_dir() or output == source or source in output.parents or output in source.parents:
            raise ValueError(f"Missing input directory or overlapping output: {source}")
    runner_files = [Path(__file__).resolve(), Path(common.__file__).resolve(), sanitizer_file]
    build = None
    if args.build_metadata:
        build_file = args.build_metadata.resolve(strict=True)
        runner_files.append(build_file)
        build = json.loads(build_file.read_text())
        if not build.get("source_sha256") or not build.get("output_sha256"):
            raise ValueError("Build metadata lacks source_sha256/output_sha256")
    for source in runner_files:
        if output == source or output in source.parents:
            raise ValueError(f"Output overlaps an input file: {source}")
    if not hasattr(os, "sched_getaffinity") or args.cpu not in os.sched_getaffinity(0):
        raise ValueError("Requested CPU unavailable; Linux CPU affinity is required")
    taskset = shutil.which("taskset")
    if not taskset:
        raise ValueError("taskset is required")
    env = {"PATH": os.environ.get("PATH", os.defpath), "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
           **sanitizer_environment(sanitizer_file), "OCUDU_MUTATE_FA_RATIO": "50", "OCUDU_FUZZ_SKIP_KNOWN": "1"}
    if "LD_LIBRARY_PATH" in os.environ:
        env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    seed_manifest = manifest(seeds)
    frozen_files = {str(p): sha(p) for p in runner_files}
    binaries, binary_hashes, selected_seeds = {}, {}, {}
    for target in args.targets:
        selected = seeds / (target + "_fuzzer")
        if not selected.is_dir() or not manifest(selected):
            raise ValueError(f"Missing or empty seed corpus: {selected}")
        selected_seeds[target] = manifest(selected)
        for arm in ARMS:
            directory = optimized if arm == "optimized_fa" else original
            suffix = "_fuzzer" if arm == "baseline" else "_fa_fuzzer"
            binary = (directory / (target + suffix)).resolve(strict=True)
            if not binary.is_file() or not os.access(binary, os.X_OK):
                raise ValueError(f"Executable missing: {binary}")
            if output == binary or output in binary.parents:
                raise ValueError(f"Output overlaps executable: {binary}")
            binaries[(target, arm)] = binary
            binary_hashes[f"{target}/{arm}"] = sha(binary)
            if build and arm == "optimized_fa" and build["output_sha256"].get(str(binary)) != sha(binary):
                raise ValueError(f"Optimized binary differs from build metadata: {binary}")

    def unchanged():
        return (manifest(seeds) == seed_manifest and
                all(sha(Path(path)) == value for path, value in frozen_files.items()) and
                all(sha(path) == binary_hashes[f"{target}/{arm}"] for (target, arm), path in binaries.items()))

    plan = [{"target": target, "rep": rep, "order": ORDERS[rep % 3], "seed": 1000 + rep * 1000000}
            for target in args.targets for rep in range(args.repetitions)]
    report = {
        "scope": "same local batch: baseline versus original FA versus optimized FA; exploratory throughput measurement",
        "limitations": [
            "This is not the official R1 Docker 600-second parallelism-4 experiment.",
            "Same starting corpus and seed do not guarantee the same evolving corpus, workload or coverage.",
            "Three cyclic orders balance ordinal position, not every possible carryover ordering.",
            "Ratios of arm medians and medians of per-repetition ratios are distinct; both are labeled separately."],
        "status": "planned" if args.dry_run else "running", "seconds": args.seconds,
        "repetitions": args.repetitions, "parallelism": 1, "cpu": args.cpu, "machine": list(os.uname()),
        "targets": args.targets,
        "base_environment": env, "binary_paths": {f"{target}/{arm}": str(path) for (target, arm), path in binaries.items()},
        "binary_sha256": binary_hashes, "input_seed_root": str(seeds), "input_seed_manifest": seed_manifest,
        "input_seed_manifest_sha256": manifest_hash(seed_manifest), "frozen_input_files_sha256": frozen_files,
        "optimized_source_sha256": build["source_sha256"] if build else None,
        "plan": plan, "expected_runs": len(plan) * 3, "trials": [], "summary": {},
        "metric": "executed_units / precise wall seconds; percentages use median throughput in each arm"}
    if args.dry_run:
        print(json.dumps(report, indent=2))
        return
    output.mkdir(parents=True, exist_ok=False)
    save(output / "summary.json", report)
    try:
        for item in plan:
            target, rep = item["target"], item["rep"]
            for position, arm in enumerate(item["order"]):
                if not unchanged():
                    raise RuntimeError("Frozen binary, seeds, runner or configuration changed before trial")
                folder = output / f"{target}-rep{rep}-{arm}"
                folder.mkdir()
                corpus, artifacts = folder / "corpus", folder / "artifacts"
                shutil.copytree(seeds / (target + "_fuzzer"), corpus)
                artifacts.mkdir()
                start_manifest = manifest(corpus)
                if start_manifest != selected_seeds[target]:
                    raise RuntimeError("Copied starting corpus differs from frozen seeds")
                trial_env = dict(env, OCUDU_FUZZ_STATS_FILE=str(folder / "harness-stats.bin"),
                                 OCUDU_FUZZ_MUTATION_STATS_FILE=str(folder / "mutation-stats.bin"))
                binary = binaries[(target, arm)]
                command = [taskset, "-c", str(args.cpu), str(binary), str(corpus),
                           f"-max_total_time={args.seconds}", f"-seed={item['seed']}", "-len_control=100",
                           "-max_len=4096", "-timeout=5", "-rss_limit_mb=2048", "-print_final_stats=1",
                           f"-artifact_prefix={artifacts}/"]
                row = {"target": target, "arm": arm, "rep": rep, "order_position": position,
                       "rng_seed": item["seed"], "command": command, "environment": trial_env, "cwd": str(folder),
                       "started_utc": datetime.now(timezone.utc).isoformat(),
                       "binary_sha256": binary_hashes[f"{target}/{arm}"], "seed_manifest": start_manifest,
                       "seed_manifest_sha256": manifest_hash(start_manifest), "errors": []}
                save(folder / "run.json", row)
                interrupted = timed_out = False
                with (folder / "run.log").open("w") as log:
                    started = time.perf_counter_ns()
                    process = subprocess.Popen(command, cwd=folder, env=trial_env, stdin=subprocess.DEVNULL,
                                               stdout=log, stderr=subprocess.STDOUT)
                    try:
                        process.wait(timeout=max(args.seconds * 2, args.seconds + 30))
                    except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
                        interrupted = isinstance(error, KeyboardInterrupt)
                        timed_out = not interrupted
                        process.kill()
                        process.wait()
                    elapsed_ns = time.perf_counter_ns() - started
                text = (folder / "run.log").read_text(errors="replace")
                executed = re.findall(r"stat::number_of_executed_units:\s*(\d+)", text)
                averages = re.findall(r"stat::average_exec_per_sec:\s*(\d+)", text)
                final_corpus, findings = manifest(corpus), manifest(artifacts)
                row.update(returncode=process.returncode, timed_out=timed_out, interrupted=interrupted,
                           elapsed_ns=elapsed_ns, wall_seconds=elapsed_ns / 1e9,
                           executed_units=int(executed[0]) if len(executed) == 1 else None,
                           reported_average_exec_per_sec=int(averages[0]) if len(averages) == 1 else None,
                           final_corpus_manifest=final_corpus, final_corpus_manifest_sha256=manifest_hash(final_corpus),
                           findings=findings, error_lines=[line for line in text.splitlines() if ERROR.search(line)],
                           frozen_inputs_unchanged=unchanged())
                row["exec_per_wall_s"] = row["executed_units"] / row["wall_seconds"] if row["executed_units"] else None
                if process.returncode or timed_out or interrupted:
                    row["errors"].append("Process failed, timed out or was interrupted")
                if not row["executed_units"] or row["reported_average_exec_per_sec"] is None:
                    row["errors"].append("Missing or invalid final libFuzzer statistics")
                if findings or row["error_lines"]:
                    row["errors"].append("Finding artifact or sanitizer/libFuzzer error detected")
                if not row["frozen_inputs_unchanged"]:
                    row["errors"].append("Frozen binary, seeds, runner or configuration changed")
                save(folder / "run.json", row)
                report["trials"].append(row)
                report["summary"] = aggregate(report["trials"], args.targets)
                save(output / "summary.json", report)
                print(json.dumps({"target": target, "rep": rep, "arm": arm,
                                  "completed_runs": len(report["trials"]), "expected_runs": report["expected_runs"],
                                  "exec_per_wall_s": row["exec_per_wall_s"], "errors": row["errors"]}), flush=True)
                if row["errors"]:
                    raise RuntimeError(f"Stopped after {folder.name}: {'; '.join(row['errors'])}")
        if len(report["trials"]) != report["expected_runs"] or not unchanged():
            raise RuntimeError("Run count mismatch or frozen inputs changed")
        if any(value["complete_triplets"] != args.repetitions for value in report["summary"].values()):
            raise RuntimeError("Not every target has complete matched triplets")
        report["status"] = "complete"
        save(output / "summary.json", report)
        print(json.dumps({"status": "complete", "runs": len(report["trials"]),
                          "summary": str(output / "summary.json")}), flush=True)
    except BaseException as error:
        report["status"] = "interrupted" if isinstance(error, KeyboardInterrupt) else "failed"
        report["error"] = str(error)
        save(output / "summary.json", report)
        raise


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        print(f"benchmark_three_arms.py: {error}", file=sys.stderr)
        raise SystemExit(1)
