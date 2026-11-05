#!/usr/bin/env python3
"""Local exploratory repeated actual-fuzzer comparison; not an official M4 run."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import time

TARGETS = (
    ("mac", "mac_ul_sch_pdu"),
    ("rlc", "rlc_um_data_sn6"), ("rlc", "rlc_um_data_sn12"),
    ("rlc", "rlc_am_data_sn12"), ("rlc", "rlc_am_data_sn18"),
    ("rlc", "rlc_am_status_sn12"), ("rlc", "rlc_am_status_sn18"),
)
SANITIZERS = {"ASAN_OPTIONS", "UBSAN_OPTIONS", "LSAN_OPTIONS"}
ERROR = re.compile(
    r"ERROR: (?:AddressSanitizer|LeakSanitizer|UndefinedBehaviorSanitizer|libFuzzer)|"
    r"(?:AddressSanitizer|UndefinedBehaviorSanitizer):DEADLYSIGNAL|runtime error:|"
    r"SUMMARY: (?:AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer)|Assertion.*failed",
    re.IGNORECASE,
)


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def manifest(root):
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"Symlinks are not supported in corpus/artifact directories: {path}")
        if path.is_file():
            result[path.relative_to(root).as_posix()] = {"sha256": sha(path), "bytes": path.stat().st_size}
        elif not path.is_dir():
            raise ValueError(f"Not a regular file or directory: {path}")
    return result


def manifest_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def sanitizer_environment(path):
    values = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:]
        key, separator, value = line.partition("=")
        if not separator or key not in SANITIZERS or key in values or not value:
            raise ValueError(f"Unsupported sanitizer.env assignment: {line}")
        # The official file uses literal unquoted assignments; never execute it as shell code.
        if any(character in value for character in "\"'`$"):
            raise ValueError("sanitizer.env must contain literal unquoted values")
        values[key] = value
    if set(values) != SANITIZERS:
        raise ValueError("sanitizer.env must define ASAN_OPTIONS, UBSAN_OPTIONS and LSAN_OPTIONS")
    return values


def save(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def aggregate(trials):
    output = {}
    for _, stem in TARGETS:
        arms = {}
        for arm in ("before", "after"):
            rows = [row for row in trials if row["target"] == stem and row["arm"] == arm and not row["errors"]]
            arms[arm] = {
                "samples": len(rows),
                "exec_per_wall_s": [row["exec_per_wall_s"] for row in rows],
                "reported_average_exec_per_sec": [row["reported_average_exec_per_sec"] for row in rows],
            }
            for key in ("exec_per_wall_s", "reported_average_exec_per_sec"):
                values = arms[arm][key]
                if values:
                    arms[arm][key + "_median"] = statistics.median(values)
                    arms[arm][key + "_range"] = [min(values), max(values)]
        before, after = arms["before"], arms["after"]
        if before["samples"] and before["samples"] == after["samples"]:
            arms["wall_throughput_ratio_after_over_before"] = (
                after["exec_per_wall_s_median"] / before["exec_per_wall_s_median"])
        output[stem] = arms
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, required=True, help="Original FA binary directory")
    parser.add_argument("--after", type=Path, required=True, help="Modified FA binary directory")
    parser.add_argument("--seeds", type=Path, required=True, help="Official corpus root containing mac/ and rlc/")
    parser.add_argument("--sanitizer-env", type=Path, required=True, help="Official oracle/sanitizer.env")
    parser.add_argument("--output", type=Path, required=True, help="New directory outside all input directories")
    parser.add_argument("--seconds", type=int, default=15)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--cpu", type=int, default=0)
    args = parser.parse_args()
    if args.seconds < 1 or not 1 <= args.repetitions <= 1000 or args.cpu < 0:
        parser.error("seconds must be positive, repetitions 1..1000, cpu nonnegative")
    before, after, seeds = (path.resolve(strict=True) for path in (args.before, args.after, args.seeds))
    sanitizer_file = args.sanitizer_env.resolve(strict=True)
    output = args.output.resolve()
    for source in (before, after, seeds):
        if not source.is_dir():
            raise ValueError(f"Input directory missing: {source}")
        if output == source or source in output.parents or output in source.parents:
            raise ValueError(f"Output overlaps an input directory: {source}")
    if output == sanitizer_file or output in sanitizer_file.parents:
        raise ValueError("Output overlaps sanitizer.env")
    if not hasattr(os, "sched_getaffinity") or args.cpu not in os.sched_getaffinity(0):
        raise ValueError("Requested CPU is unavailable; this helper requires Linux taskset")
    taskset = shutil.which("taskset")
    if not taskset:
        raise ValueError("taskset is required")
    env = {"PATH": os.environ.get("PATH", os.defpath), "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
           **sanitizer_environment(sanitizer_file), "OCUDU_MUTATE_FA_RATIO": "50", "OCUDU_FUZZ_SKIP_KNOWN": "1"}
    if "LD_LIBRARY_PATH" in os.environ:
        env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    # Use a controlled environment: inherited FA/statistics/coverage settings cannot alter a trial.
    sanitizer_sha = sha(sanitizer_file)
    seed_manifest = manifest(seeds)
    binaries, binary_hashes, selected_seeds = {}, {}, {}
    for layer, stem in TARGETS:
        selected = seeds / layer / (stem + "_fuzzer")
        if not selected.is_dir() or not manifest(selected):
            raise ValueError(f"Seed corpus missing or empty: {selected}")
        selected_seeds[stem] = manifest(selected)
        for arm, directory in (("before", before), ("after", after)):
            binary = (directory / (stem + "_fa_fuzzer")).resolve(strict=True)
            if not binary.is_file() or not os.access(binary, os.X_OK):
                raise ValueError(f"Executable missing: {binary}")
            if output == binary or output in binary.parents:
                raise ValueError(f"Output overlaps executable: {binary}")
            binaries[(stem, arm)] = binary
            binary_hashes[f"{stem}/{arm}"] = sha(binary)
    if binary_hashes["mac_ul_sch_pdu/before"] != binary_hashes["mac_ul_sch_pdu/after"]:
        raise ValueError("MAC control binaries differ; copy the unchanged original MAC binary to the after directory")
    output.mkdir(parents=True, exist_ok=False)
    report = {
        "scope": "local exploratory repeated actual-fuzzer comparison; not official M4 or identical adaptive workloads",
        "limitations": [
            "Fresh identical starting seeds and RNG seeds do not guarantee identical final corpora, feedback or coverage.",
            "Short sequential measurements do not reproduce the official 600-second, parallelism-4 campaign.",
            "Unchanged MAC is a control for environmental variation; its change must be considered before attributing RLC differences to code.",
        ],
        "status": "running", "parallelism": 1, "cpu": args.cpu, "seconds": args.seconds,
        "repetitions": args.repetitions, "machine": list(os.uname()), "base_environment": env,
        "sanitizer_env_path": str(sanitizer_file), "sanitizer_env_sha256": sanitizer_sha,
        "input_seed_root": str(seeds), "input_seed_manifest": seed_manifest,
        "input_seed_manifest_sha256": manifest_hash(seed_manifest), "binary_sha256": binary_hashes,
        "trials": [], "summary": {},
    }
    save(output / "summary.json", report)
    for layer, stem in TARGETS:
        for rep in range(args.repetitions):
            order = ("before", "after") if rep % 2 == 0 else ("after", "before")
            for position, arm in enumerate(order):
                binary = binaries[(stem, arm)]
                if sha(binary) != binary_hashes[f"{stem}/{arm}"] or manifest(seeds) != seed_manifest:
                    raise RuntimeError("Executable or input seeds changed before trial")
                if sha(sanitizer_file) != sanitizer_sha:
                    raise RuntimeError("sanitizer.env changed before trial")
                folder = output / f"{stem}-rep{rep}-{arm}"
                folder.mkdir()
                corpus, artifacts = folder / "corpus", folder / "artifacts"
                shutil.copytree(seeds / layer / (stem + "_fuzzer"), corpus)
                artifacts.mkdir()
                start_manifest = manifest(corpus)
                if start_manifest != selected_seeds[stem]:
                    raise RuntimeError("Copied starting corpus differs from input corpus")
                trial_env = dict(env, OCUDU_FUZZ_STATS_FILE=str(folder / "harness-stats.bin"),
                                 OCUDU_FUZZ_MUTATION_STATS_FILE=str(folder / "mutation-stats.bin"))
                command = [taskset, "-c", str(args.cpu), str(binary), str(corpus),
                           f"-max_total_time={args.seconds}", f"-seed={1000 + rep * 1000000}",
                           "-len_control=100", "-max_len=4096", "-timeout=5", "-rss_limit_mb=2048",
                           "-print_final_stats=1", f"-artifact_prefix={artifacts}/"]
                row = {"target": stem, "arm": arm, "rep": rep, "pair_position": position,
                       "command": command, "environment": trial_env, "cwd": str(folder),
                       "started_utc": datetime.now(timezone.utc).isoformat(),
                       "binary_sha256": sha(binary), "seed_manifest": start_manifest,
                       "seed_manifest_sha256": manifest_hash(start_manifest), "errors": []}
                save(folder / "run.json", row)
                interrupted = timed_out = False
                with (folder / "run.log").open("w") as stream:
                    started = time.perf_counter_ns()
                    process = subprocess.Popen(command, cwd=folder, env=trial_env, stdin=subprocess.DEVNULL,
                                               stdout=stream, stderr=subprocess.STDOUT)
                    try:
                        process.wait(timeout=max(args.seconds * 2, args.seconds + 30))
                    except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
                        interrupted = isinstance(error, KeyboardInterrupt)
                        timed_out = not interrupted
                        process.kill()
                        process.wait()
                    elapsed_ns = time.perf_counter_ns() - started
                log = (folder / "run.log").read_text(errors="replace")
                executed = re.findall(r"stat::number_of_executed_units:\s*(\d+)", log)
                averages = re.findall(r"stat::average_exec_per_sec:\s*(\d+)", log)
                final_corpus, findings = manifest(corpus), manifest(artifacts)
                row.update(returncode=process.returncode, timed_out=timed_out, interrupted=interrupted,
                           elapsed_ns=elapsed_ns, wall_seconds=elapsed_ns / 1e9,
                           executed_units=int(executed[0]) if len(executed) == 1 else None,
                           reported_average_exec_per_sec=int(averages[0]) if len(averages) == 1 else None,
                           final_corpus_manifest=final_corpus, final_corpus_manifest_sha256=manifest_hash(final_corpus),
                           findings=findings, error_lines=[line for line in log.splitlines() if ERROR.search(line)],
                           binary_sha256_after=sha(binary), input_seeds_unchanged=manifest(seeds) == seed_manifest)
                row["exec_per_wall_s"] = row["executed_units"] / row["wall_seconds"] if row["executed_units"] else None
                if process.returncode or timed_out or interrupted:
                    row["errors"].append("Process failed, timed out or was interrupted")
                if not row["executed_units"] or row["reported_average_exec_per_sec"] is None:
                    row["errors"].append("Missing or invalid final libFuzzer statistics")
                if findings or row["error_lines"]:
                    row["errors"].append("Finding artifact or sanitizer/libFuzzer error detected")
                if (not row["input_seeds_unchanged"] or row["binary_sha256_after"] != row["binary_sha256"]
                        or sha(sanitizer_file) != sanitizer_sha):
                    row["errors"].append("Input seeds, executable or sanitizer.env changed")
                if sha(binaries[("mac_ul_sch_pdu", "before")]) != sha(binaries[("mac_ul_sch_pdu", "after")]):
                    row["errors"].append("Unchanged MAC control binaries no longer match")
                save(folder / "run.json", row)
                report["trials"].append(row)
                report["summary"] = aggregate(report["trials"])
                report["status"] = "failed" if row["errors"] else "running"
                save(output / "summary.json", report)
                print(json.dumps({"target": stem, "rep": rep, "arm": arm, "status": report["status"],
                                  "exec_per_wall_s": row["exec_per_wall_s"],
                                  "reported_average_exec_per_sec": row["reported_average_exec_per_sec"],
                                  "summary": str(output / "summary.json")}), flush=True)
                if row["errors"]:
                    raise RuntimeError(f"Stopped after {folder.name}: {'; '.join(row['errors'])}")
    if any(sha(binary) != binary_hashes[f"{stem}/{arm}"] for (stem, arm), binary in binaries.items()):
        raise RuntimeError("A benchmark binary changed during the comparison")
    report["status"] = "complete"
    save(output / "summary.json", report)
    print(json.dumps({"status": "complete", "trials": len(report["trials"]),
                      "summary": str(output / "summary.json")}), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        print(f"benchmark_fuzzer.py: {error}", file=sys.stderr)
        raise SystemExit(1)
