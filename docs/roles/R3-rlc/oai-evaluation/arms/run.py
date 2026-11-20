"""Run serial paired measurements on the fixed ordinary UM/SN12 workload."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

TRIALS = 20_000
SEEDS = tuple(range(101, 111))
OBS = ["trials", "rejected", "full", "first", "last", "delivered", "first_reassembly", "mismatches"]
FLAGS = ["-max_len=5", "-len_control=0", "-cross_over=0", "-reduce_inputs=0",
         "-reload=0", "-print_final_stats=1"]
FIXTURES = {"full.bin": bytes([0, ord("Q")]), "first.bin": bytes([64, 0, ord("A")])}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute(build, unit, out, arm, seed, reference, fixtures=FIXTURES, seconds=None):
    work = out / f"{arm}-{seed}"
    work.mkdir()
    corpus = work / "inputs"
    corpus.mkdir()
    for name, data in fixtures.items():
        (corpus / name).write_bytes(data)
    binary = build / arm
    argv = [binary, *FLAGS, f"-seed={seed}"]
    if reference:
        argv += ["-runs=1", *sorted(corpus.iterdir())]
    else:
        argv += [f"-max_total_time={seconds}" if seconds is not None else f"-runs={TRIALS}", corpus]
    raw, profile = work / "oai.profraw", work / "oai.profdata"
    stderr = work / "engine.log"
    env = dict(os.environ, LLVM_PROFILE_FILE=str(raw), OCUDU_MUTATE_FA_RATIO="50")
    start = time.monotonic()
    with stderr.open("w") as err:
        subprocess.run(argv, cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=err, check=True, timeout=120)
    wall = time.monotonic() - start
    log = stderr.read_text()
    observation = re.findall(r"^ARM_OBS ([0-9 ]+)$", log, re.M)
    if len(observation) != 1:
        raise ValueError(f"missing observations: {work}")
    counts = dict(zip(OBS, map(int, observation[0].split()), strict=True))
    if counts["mismatches"] or counts["trials"] != sum(counts[k] for k in ("rejected", "first", "full", "last")):
        raise ValueError(f"unexpected delivery/counts: {counts}")
    if counts["delivered"] != counts["full"] + counts["last"]:
        raise ValueError(f"unexpected callback counts: {counts}")
    if not reference:
        stats = re.search(r"stat::number_of_executed_units:\s+(\d+)", log)
        if not stats or int(stats[1]) != counts["trials"] or (seconds is None and counts["trials"] != TRIALS):
            raise ValueError(f"unequal budgets: {work}: {counts['trials']}; {stats}")
    subprocess.run(["llvm-profdata-18", "merge", "-sparse", raw, "-o", profile], check=True)
    export = work / "coverage.json"
    with export.open("w") as stream:
        subprocess.run(["llvm-cov-18", "export", "-summary-only", f"-instr-profile={profile}",
                        binary, unit], stdout=stream, check=True)
    files = json.loads(export.read_text())["data"][0]["files"]
    if len(files) != 1 or Path(files[0]["filename"]) != unit:
        raise ValueError(f"unexpected file scope: {export}")
    result = {"arm": arm, "seed": seed, "phase": "seed-only" if reference else "campaign",
              **counts, "wall_seconds": round(wall, 6)}
    for key in ("lines", "branches", "functions"):
        summary = files[0]["summary"][key]
        result[key + "_hit"], result[key + "_total"] = summary["covered"], summary["count"]
    result.update(log_sha256=digest(stderr), export_sha256=digest(export))
    print(arm, seed, result["branches_hit"], counts, flush=True)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build", required=True, type=Path)
    p.add_argument("--oai", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--catalog-only", action="store_true", help="replay every ordinary fixture exactly once")
    p.add_argument("--seconds", type=int, choices=[2], help="supplementary equal-time campaign")
    args = p.parse_args()
    if args.catalog_only and args.seconds is not None:
        p.error("--seconds and --catalog-only are separate experiments")
    build, out = args.build.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    unit = args.oai.resolve() / "openair2/LAYER2/nr_rlc/nr_rlc_entity_um.c"
    if args.catalog_only:
        fixtures = {}
        for payload in range(256):
            fixtures[f"full-{payload}"] = bytes([0, payload])
            for sn in range(4):
                fixtures[f"first-{sn}-{payload}"] = bytes([64, sn, payload])
                fixtures[f"last-{sn}-{payload}"] = bytes([128, sn, 0, 1, payload])
        row = execute(build, unit, out, "baseline", 1, True, fixtures)
        row["phase"] = "complete-fixed-domain"
        if (row["trials"], row["rejected"], row["delivered"]) != (2304, 0, 1280):
            raise ValueError(f"catalog accounting mismatch: {row}")
        (out / "catalog.json").write_text(json.dumps(row, indent=2)+"\n")
        return
    rows = []
    for arm in ("baseline", "fa"):
        rows.append(execute(build, unit, out, arm, 1, True))
    for i, seed in enumerate(SEEDS):
        order = ("baseline", "fa") if i % 2 == 0 else ("fa", "baseline")
        for arm in order:
            rows.append(execute(build, unit, out, arm, seed, False, seconds=args.seconds))
    with (out / "runs.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    provenance = {"oai_um_sha256": digest(unit), "budgets": TRIALS if args.seconds is None else None, "seconds": args.seconds, "seeds": SEEDS, "flags": FLAGS,
                  "initial_corpus_hex": {k:v.hex() for k,v in FIXTURES.items()},
                  "binaries": {a:digest(build/a) for a in ("fa","baseline")},
                  "compiler": subprocess.check_output(["clang-18","--version"],text=True).splitlines()[0]}
    (out / "experiment.json").write_text(json.dumps(provenance, indent=2)+"\n")


if __name__ == "__main__":
    main()
