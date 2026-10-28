#!/usr/bin/env python3
"""Replay STATUS seeds through both arms and smoke-test two real FA binaries.

Uses the fixed upstream parser's accept/reject behavior, not protocol validity.
Keeps H10 separate from the pending common H11 integration.
"""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from check_runtime import replay, sanitizer_options
from generate_seeds import SEEDS

EXPECTED = {
    "empty": False, "ack_only": True, "ack_max": True, "one_nack": True,
    "nack_so": True, "nack_range": True, "nack_so_range": True,
    "two_contiguous_nacks": True, "truncated_nack": False,
    "truncated_so": False, "truncated_range": False,
    "unsupported_cpt": False, "reserved": False, "dc_data": False,
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", required=True, type=Path)
    parser.add_argument("--seed-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--runs", type=int, default=20000)
    args = parser.parse_args()
    if sys.platform != "linux" or sys.byteorder != "little" or args.runs < 100:
        parser.error("Use little-endian Linux and at least 100 runs")
    build, seeds, output = (p.resolve() for p in (args.build_dir, args.seed_dir, args.output))
    root = Path(__file__).resolve().parents[2]
    if output == seeds or seeds in output.parents:
        parser.error("Evidence must not be written inside the source seed directory")
    if (output == root or root in output.parents) and root / "out" not in output.parents:
        parser.error("Keep evidence outside the repository or under ignored out/")
    targets = ["rlc_am_status_sn12_fuzzer", "rlc_am_status_sn18_fuzzer"]
    options = sanitizer_options()
    binaries, seed_hashes = {}, {}
    for base in targets:
        folder = seeds / base
        if not folder.is_dir() or {p.name for p in folder.iterdir()} != set(EXPECTED):
            parser.error(f"Unexpected seed set: {folder}")
        seed_hashes[base] = {}
        for name in EXPECTED:
            path = folder / name
            if path.is_symlink() or not path.is_file() or path.read_bytes() != bytes.fromhex(SEEDS[base][name]):
                parser.error(f"Changed seed: {path}")
            seed_hashes[base][name] = hashlib.sha256(path.read_bytes()).hexdigest()
        for name in (base, base.replace("_fuzzer", "_fa_fuzzer")):
            binary = build / "harnesses" / name
            if not binary.is_file() or not os.access(binary, os.X_OK):
                parser.error(f"Missing executable: {binary}")
            binaries[name] = binary
    with (build / "harnesses/manifest.tsv").open() as stream:
        registered = {r["name"] for r in csv.DictReader(stream, delimiter="\t")}
    if not set(binaries) <= registered:
        parser.error("STATUS pair missing from runner manifest")
    output.mkdir(parents=True, exist_ok=False)
    report = {"scope": "STATUS functional validation; H11 and official M4 metrics excluded",
              "binary_sha256": {n: hashlib.sha256(p.read_bytes()).hexdigest() for n, p in binaries.items()},
              "seed_sha256": seed_hashes, "replay": [], "smoke": []}
    for base in targets:
        for name in (base, base.replace("_fuzzer", "_fa_fuzzer")):
            for case, accepted in EXPECTED.items():
                report["replay"].append(replay(binaries[name], seeds / base / case, accepted, output, options))
        for arm, ratio in (("base", None), ("fa50", 50), ("fa100", 100)):
            name = base if ratio is None else base.replace("_fuzzer", "_fa_fuzzer")
            run_dir = output / (base + "--" + arm)
            corpus = run_dir / "corpus"
            shutil.copytree(seeds / base, corpus)
            command = [str(binaries[name]), str(corpus), f"-runs={args.runs}", "-seed=1",
                       "-len_control=100", "-max_len=4096", "-timeout=5",
                       "-rss_limit_mb=2048", "-print_final_stats=1"]
            env = dict(os.environ, **options)
            for key in ("OCUDU_FUZZ_STATS_FILE", "OCUDU_FUZZ_MUTATION_STATS_FILE", "OCUDU_MUTATE_FA_RATIO"):
                env.pop(key, None)
            if ratio is not None:
                env["OCUDU_MUTATE_FA_RATIO"] = str(ratio)
            log_path = run_dir / "fuzzer.log"
            try:
                with log_path.open("w") as log:
                    process = subprocess.run(command, cwd=run_dir, env=env, stdout=log,
                                             stderr=subprocess.STDOUT, timeout=120, check=False)
                returncode = process.returncode
            except subprocess.TimeoutExpired:
                returncode = None
            text = log_path.read_text(errors="replace")
            custom = "found LLVMFuzzerCustomMutator" in text
            units = re.findall(r"^stat::number_of_executed_units:\s*(\d+)\s*$", text, re.M)
            passed = (returncode == 0 and custom == (ratio is not None) and units == [str(args.runs)] and
                      not re.search(r"ERROR: (?:AddressSanitizer|UndefinedBehaviorSanitizer)|runtime error:", text))
            report["smoke"].append({"target": name, "ratio": ratio, "command": command,
                                    "returncode": returncode, "custom_mutator": custom,
                                    "executed_units": units, "log": str(log_path), "passed": passed})
            print(("PASS " if passed else "FAIL ") + base + " " + arm, flush=True)
    report["passed"] = all(r["passed"] for k in ("replay", "smoke") for r in report[k])
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"Replay {sum(r['passed'] for r in report['replay'])}/56; "
          f"smoke {sum(r['passed'] for r in report['smoke'])}/6; report: {output / 'summary.json'}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
