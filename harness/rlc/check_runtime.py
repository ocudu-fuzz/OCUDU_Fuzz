#!/usr/bin/env python3
"""Replay 18 known RLC cases against six real Linux/libFuzzer executables.

Checks parser accept/reject results and H10's one count_input() per callback.
Expected results come from OCUDU ef6f83ce1c's UM/AM header and STATUS parsers,
not from nominal protocol validity. Generate the seeds with generate_seeds.py.
Logs, mmap counters and summary.json are retained in a NEW directory outside
the repository or under its ignored out/ directory.

LLVM 18 fixed-file replay does not run the corpus-mode startup empty callback.
Its leak detector can repeat the SAME file once. Compare H10 with libFuzzer's
actual callback count, not the requested -runs count; keep leak checks enabled.
Sources: llvmorg-18.1.8/compiler-rt/lib/fuzzer/FuzzerDriver.cpp (RunOneTest,
RunIndividualFiles) and FuzzerLoop.cpp (ExecuteCallback, PrintFinalStats,
TryDetectingAMemoryLeak, ReadAndExecuteSeedCorpora), in llvm/llvm-project.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
# (name, exact raw bytes, expected parser result). Empty is tested explicitly:
# corpus directory replay omits zero-length files, so it cannot replace this.
CASES = {
    "rlc_um_data_sn6_fuzzer": [
        ("full", "00aa", True), ("empty", "", False),
        ("truncated_so", "8000", False),
    ],
    "rlc_um_data_sn12_fuzzer": [
        ("full", "00aa", True), ("empty", "", False),
        ("truncated_so", "800000", False),
    ],
    "rlc_am_data_sn12_fuzzer": [
        ("full", "8000aa", True), ("empty", "", False),
        ("truncated_so", "a00000", False),
    ],
    "rlc_am_data_sn18_fuzzer": [
        ("full", "800000aa", True), ("empty", "", False),
        ("truncated_so", "a0000000", False),
    ],
    "rlc_am_status_sn12_fuzzer": [
        ("ack_only", "000000", True), ("empty", "", False),
        ("truncated_nack", "000080", False),
    ],
    "rlc_am_status_sn18_fuzzer": [
        ("ack_only", "000000", True), ("empty", "", False),
        ("truncated_nack", "000002", False),
    ],
}


def sanitizer_options():
    """Read the team's simple KEY=value file without running shell code."""
    options = {}
    for line in (ROOT / "oracle/sanitizer.env").read_text().splitlines():
        words = shlex.split(line, comments=True)
        if not words:
            continue
        if len(words) != 1 or "=" not in words[0]:
            raise ValueError("Unsupported assignment in oracle/sanitizer.env")
        key, value = words[0].split("=", 1)
        if key not in {"ASAN_OPTIONS", "UBSAN_OPTIONS", "LSAN_OPTIONS"}:
            raise ValueError("Unexpected sanitizer option: " + key)
        options[key] = value
    if set(options) != {"ASAN_OPTIONS", "UBSAN_OPTIONS", "LSAN_OPTIONS"}:
        raise ValueError("oracle/sanitizer.env must define ASan, UBSan and LSan options")
    return options


def replay(binary, seed, accepted, output, options):
    name = binary.name + "--" + seed.name
    stats_path = output / (name + ".valid.bin")
    log_path = output / (name + ".log")
    stats_path.write_bytes(bytes(16))
    command = [str(binary), "-runs=1", "-print_final_stats=1", str(seed)]
    env = dict(os.environ, **options, OCUDU_FUZZ_STATS_FILE=str(stats_path))
    result = {"target": binary.name, "seed": seed.name,
              "expected_parser_accepted": accepted, "command": command,
              "log": str(log_path), "stats_file": str(stats_path)}
    errors = []
    print("RUN " + shlex.join(command), flush=True)
    with log_path.open("w") as log:
        log.write("Command: " + shlex.join(command) + "\n")
        log.flush()
        try:
            process = subprocess.run(command, env=env, cwd=output, stdout=log,
                                     stderr=subprocess.STDOUT, timeout=30, check=False)
            result["returncode"] = process.returncode
            if process.returncode != 0:
                errors.append(f"process exited {process.returncode}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            result["returncode"] = None
            errors.append(str(exc))
    text = log_path.read_text(errors="replace")
    fixed_mode = re.findall(r": Running (\d+) inputs (\d+) time\(s\) each\.", text)
    if fixed_mode != [("1", "1")]:
        errors.append("missing single-file, single-run libFuzzer banner")
    if f"Executed {seed} in " not in text:
        errors.append("libFuzzer did not report completion of the selected seed")
    units = re.findall(r"^stat::number_of_executed_units:\s*(\d+)\s*$", text, re.M)
    callbacks = int(units[0]) if len(units) == 1 else None
    result["libfuzzer_callbacks"] = callbacks
    if callbacks not in (1, 2):
        errors.append(f"expected 1 callback (or 2 with leak recheck), got {callbacks}")
    raw = stats_path.read_bytes()
    if len(raw) != 16:
        errors.append(f"H10 mmap is {len(raw)} bytes, expected 16")
    else:
        inputs, successes = struct.unpack("<QQ", raw)
        result["h10"] = {"inputs": inputs, "accepted": successes,
                         "rejected": inputs - successes}
        if inputs != callbacks:
            errors.append(f"H10 input count {inputs} != libFuzzer callbacks {callbacks}")
        expected_successes = callbacks if accepted else 0
        if successes != expected_successes:
            errors.append(f"H10 accepted {successes} != expected {expected_successes}")
    result["errors"] = errors
    result["passed"] = not errors
    print(("PASS " if not errors else "FAIL ") + name + ": " +
          json.dumps(result.get("h10")) + f", callbacks={callbacks}", flush=True)
    for error in errors:
        print("  " + error, file=sys.stderr)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", required=True, type=Path,
                        help="CMake build directory, or its harnesses directory")
    parser.add_argument("--seed-dir", required=True, type=Path,
                        help="Output directory from generate_seeds.py")
    parser.add_argument("--output", required=True, type=Path,
                        help="New evidence directory outside the repository or under its out/ directory")
    args = parser.parse_args()
    if sys.platform != "linux" or sys.byteorder != "little":
        parser.error("Run on the supported little-endian Linux build host")
    build, seeds, output = (p.resolve() for p in (args.build_dir, args.seed_dir, args.output))
    in_repository = output == ROOT or ROOT in output.parents
    in_output_tree = ROOT / "out" in output.parents
    if in_repository and not in_output_tree:
        parser.error("Keep generated logs/counters outside the repository or under its out/ directory")
    binaries = {}
    try:
        options = sanitizer_options()
        for target, cases in CASES.items():
            candidates = [build / "harnesses" / target, build / target]
            binary = next((p for p in candidates if p.is_file() and os.access(p, os.X_OK)), None)
            if binary is None:
                raise ValueError(f"Missing executable {target} under {build}")
            binaries[target] = binary
            for name, expected_hex, _ in cases:
                seed = seeds / target / name
                if not seed.is_file() or seed.read_bytes() != bytes.fromhex(expected_hex):
                    raise ValueError(f"Missing/modified known seed: {seed}; regenerate into a new directory")
        output.mkdir(parents=True, exist_ok=False)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    report = {"scope": "real parser replay and H10 accounting; not protocol/state conformance",
              "build_dir": str(build), "seed_dir": str(seeds),
              "sanitizer_options": options,
              "binary_sha256": {name: hashlib.sha256(path.read_bytes()).hexdigest()
                                for name, path in binaries.items()}, "cases": []}
    for target, cases in CASES.items():
        for name, _, accepted in cases:
            report["cases"].append(replay(binaries[target], seeds / target / name,
                                          accepted, output, options))
    report["passed"] = all(case["passed"] for case in report["cases"])
    report_path = output / "summary.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    passed = sum(case["passed"] for case in report["cases"])
    print(f"{passed}/{len(report['cases'])} cases passed across {len(CASES)} targets. Report: {report_path}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
