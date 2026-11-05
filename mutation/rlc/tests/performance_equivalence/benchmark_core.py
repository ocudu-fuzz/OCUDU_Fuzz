#!/usr/bin/env python3
"""Benchmark the ASan/UBSan mutation objects from a successful check.py run."""
import argparse
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SOURCE_NAMES = ("field_mutator.cpp", "status_mutator.cpp")
OBJECT_NAMES = ("field_mutator.o", "status_mutator.o",
                "field_mutator-reference.o", "status_mutator-reference.o")
INPUT_NAMES = (
    "mutation/rlc/field_mutator.cpp", "mutation/rlc/status_mutator.cpp",
    "mutation/rlc/field_mutator.h", "mutation/rlc/status_mutator.h",
    "mutation/common/include/ocudu_mutate/mutate.h", "schemas/rlc_pdu_schema.json",
    "mutation/rlc/generate_layout.py", "mutation/rlc/generate_status_layout.py",
    "mutation/rlc/schema_adapter.py",
)
PROFILE_NAMES = (
    "rlc_um_data_sn6_fuzzer", "rlc_um_data_sn12_fuzzer", "rlc_am_data_sn12_fuzzer",
    "rlc_am_data_sn18_fuzzer", "rlc_am_status_sn12_fuzzer", "rlc_am_status_sn18_fuzzer",
)
REFERENCE_NAMES = ("field_mutator.cpp", "field_mutator.h", "status_mutator.cpp", "status_mutator.h")
GENERATED_NAMES = ("rlc_layout_generated.h", "rlc_status_layout_generated.h")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_hashes(repo):
    return {name: sha256(repo / "mutation/rlc" / name) for name in SOURCE_NAMES}


def require_checked_sources(repo, checked_summary):
    current = source_hashes(repo)
    if checked_summary.get("status") != "equal":
        raise ValueError("The differential check must have status 'equal'")
    if checked_summary.get("current_sha256") != current:
        raise ValueError("Current core source hashes differ from the checked objects; rerun check.py")
    return current


def manifest(repo, paths):
    return {path.relative_to(repo).as_posix(): sha256(path) for path in sorted(paths)}


def manifest_sha256(entries):
    return hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def provenance(repo, checked):
    # Match check.py's recursive corpus selection; benchmark.cpp's narrower selection is also recorded.
    corpus = repo / "corpus/rlc"
    seeds = manifest(repo, (path for path in corpus.rglob("*")
                            if path.is_file() and path.suffix != ".md"
                            and not any(part.startswith(".") for part in path.relative_to(corpus).parts)))
    benchmark_seeds = manifest(repo, (path for profile in PROFILE_NAMES
                                      for path in (repo / "corpus/rlc" / profile).iterdir()
                                      if path.is_file() and not path.name.startswith(".")))
    return {
        "inputs_sha256": {name: sha256(repo / name) for name in sorted(INPUT_NAMES)},
        "object_sha256": {name: sha256(checked / name) for name in OBJECT_NAMES},
        "reference_sha256": {name: sha256(checked / "reference" / name) for name in REFERENCE_NAMES},
        "generated_sha256": {name: sha256(checked / "generated" / name) for name in GENERATED_NAMES},
        "check_cpp_sha256": sha256(HERE / "check.cpp"),
        "check_driver_sha256": sha256(HERE / "check.py"),
        "seed_manifest": seeds,
        "seed_manifest_sha256": manifest_sha256(seeds),
        "benchmark_seed_manifest": benchmark_seeds,
        "benchmark_seed_manifest_sha256": manifest_sha256(benchmark_seeds),
    }


def require_recorded_provenance(checked_summary, actual):
    verified = []
    for key, value in actual.items():
        if key in checked_summary:
            if checked_summary[key] != value:
                raise ValueError(f"Checked {key} differs from current files; rerun check.py")
            verified.append(key)
    return sorted(verified)


def distribution(values):
    return {"median": statistics.median(values), "min": min(values), "max": max(values)}


def summarize(csv_path, requested):
    with csv_path.open(newline="") as stream:
        reader = csv.DictReader(stream)
        expected = ["workload", "rep", "first", "iterations", "reference_ns_per_call",
                    "current_ns_per_call", "speedup", "checksum"]
        if reader.fieldnames != expected:
            raise ValueError("Unexpected benchmark CSV columns")
        rows = list(reader)
    if len(rows) != 50:
        raise ValueError(f"Expected 50 measurement rows, received {len(rows)}")
    groups = {}
    for row in rows:
        rep, iterations = int(row["rep"]), int(row["iterations"])
        if rep not in range(5) or iterations < 1 or (requested and iterations != requested):
            raise ValueError("Unexpected repetition or iteration count")
        if row["first"] != ("current" if rep % 2 else "reference"):
            raise ValueError("Unexpected measurement order")
        int(row["checksum"], 16)
        for key in ("reference_ns_per_call", "current_ns_per_call", "speedup"):
            row[key] = float(row[key])
            if not math.isfinite(row[key]) or row[key] <= 0:
                raise ValueError(f"Invalid {key} in benchmark output")
        row["rep"], row["iterations"] = rep, iterations
        groups.setdefault(row["workload"], []).append(row)
    if len(groups) != 10:
        raise ValueError("Expected six corpus profiles and four STATUS chain workloads")
    summary = {}
    for name, samples in groups.items():
        if sorted(row["rep"] for row in samples) != list(range(5)):
            raise ValueError(f"Missing or duplicate repetition in {name}")
        counts = {row["iterations"] for row in samples}
        if len(counts) != 1:
            raise ValueError(f"Iteration count changed between repetitions in {name}")
        summary[name] = {
            "repetitions": 5,
            "iterations_per_arm": counts.pop(),
            **{key: distribution([row[key] for row in samples])
               for key in ("reference_ns_per_call", "current_ns_per_call", "speedup")},
        }
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=HERE.parents[3])
    parser.add_argument("--checked-output", type=Path, required=True,
                        help="Successful check.py --output directory; objects are reused")
    parser.add_argument("--output", type=Path, required=True, help="New benchmark output directory")
    parser.add_argument("--compiler", default="clang++-18")
    parser.add_argument("--iterations", type=int, default=0,
                        help="Calls per arm and repetition; 0 calibrates each workload")
    parser.add_argument("--cpu", type=int, help="Optional single CPU for taskset -c (Linux)")
    args = parser.parse_args()
    if not 0 <= args.iterations <= 10000000:
        parser.error("--iterations must be 0..10000000")
    if args.cpu is not None and args.cpu < 0:
        parser.error("--cpu must be nonnegative")
    repo, checked, output = args.repo.resolve(), args.checked_output.resolve(), args.output.resolve()
    checked_summary_path = checked / "summary.json"
    checked_summary = json.loads(checked_summary_path.read_text())
    current = require_checked_sources(repo, checked_summary)
    compiler = subprocess.check_output([args.compiler, "--version"], text=True).splitlines()[0]
    if compiler != checked_summary.get("compiler"):
        raise ValueError("Compiler version differs from check.py's recorded compiler")
    objects = [checked / name for name in OBJECT_NAMES]
    recorded = provenance(repo, checked)
    verified_keys = require_recorded_provenance(checked_summary, recorded)
    source = HERE / "benchmark.cpp"
    output.mkdir(parents=True, exist_ok=False)
    binary = output / "benchmark"
    build_command = [args.compiler, "-std=c++17", "-O2", "-g", "-fno-omit-frame-pointer",
                     "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                     "-I", str(repo / "mutation/rlc"), "-I", str(repo / "mutation/common/include"),
                     "-I", str(checked), "-I", str(checked / "generated"),
                     str(source), *map(str, objects), "-o", str(binary)]
    run_command = (["taskset", "-c", str(args.cpu)] if args.cpu is not None else [])
    run_command += [str(binary), str(repo / "corpus/rlc"), str(args.iterations)]
    sanitizer_env = {"ASAN_OPTIONS": "detect_leaks=1:abort_on_error=0:exitcode=86",
                     "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1:exitcode=86",
                     "LSAN_OPTIONS": ""}
    metadata = {
        "checked_output": str(checked),
        "checked_summary_sha256": sha256(checked_summary_path),
        "base_commit": checked_summary.get("base_commit"),
        "compiler": compiler,
        "current_sha256": current,
        **recorded,
        "checked_provenance_keys_verified": verified_keys,
        "benchmark_sha256": sha256(source),
        "benchmark_driver_sha256": sha256(Path(__file__).resolve()),
        "build_command": build_command,
        "run_command": run_command,
        "sanitizer_environment": sanitizer_env,
        "cpu": args.cpu,
        "requested_iterations": args.iterations,
    }
    (output / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    with (output / "build.stdout").open("w") as stdout, (output / "build.stderr").open("w") as stderr:
        build = subprocess.run(build_command, stdout=stdout, stderr=stderr)
    if build.returncode:
        raise RuntimeError(f"Build exited {build.returncode}; see {output / 'build.stderr'}")
    require_checked_sources(repo, checked_summary)
    if recorded != provenance(repo, checked):
        raise RuntimeError("Inputs or checked artifacts changed during build; rerun in a stable checkout")
    with (output / "run.csv").open("w") as stdout, (output / "run.stderr").open("w") as stderr:
        run = subprocess.run(run_command, env=dict(os.environ, **sanitizer_env), stdout=stdout, stderr=stderr)
    if run.returncode:
        raise RuntimeError(f"Benchmark exited {run.returncode}; see {output / 'run.stderr'}")
    require_checked_sources(repo, checked_summary)
    if (recorded != provenance(repo, checked) or metadata["benchmark_sha256"] != sha256(source)
            or metadata["benchmark_driver_sha256"] != sha256(Path(__file__).resolve())
            or metadata["checked_summary_sha256"] != sha256(checked_summary_path)):
        raise RuntimeError("Inputs, benchmark source or checked artifacts changed during measurement; rerun in a stable checkout")
    summary = {
        **metadata,
        "status": "equal_checksums",
        "workloads": summarize(output / "run.csv", args.iterations),
        "scope": "Fixed-input mutation core with ASan/UBSan; five alternating-order repetitions",
        "timing": "Mutation calls, RNG construction and result stores; input resets and returned-output hashing excluded",
        "limitations": [
            "Output checksums compare returned bytes, size, flags, selected operation and RNG state for these inputs.",
            "Matching checksums do not prove two evolving fuzzing runs have the same corpus or coverage.",
            "Core timings exclude the protocol parser, libFuzzer scheduling and byte fallback; they are not full-fuzzer exec/s.",
            "Legacy check.py summaries without provenance keys cannot verify pre-existing object/input hashes; available keys are listed above.",
        ],
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"benchmark_core.py: {error}", file=sys.stderr)
        raise SystemExit(1)
