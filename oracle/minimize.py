#!/usr/bin/env python3
"""Crash input minimization for OCUDU_Fuzz (owner: R1, M3 "크래시 최소화 + dedup").

Shrinks a crashing input with libFuzzer's `-minimize_crash=1` and VERIFIES the result with the oracle: the minimized
input must reproduce the same stack_hash (kind + top frames) three times, otherwise the minimizer slipped onto a different
bug and the original input is kept. libFuzzer's own dedup token check needs sanitizer `dedup_token_length`, which
oracle/sanitizer.env does not set, so the stack_hash check here is the real guard.

Usage (also available as `python3 oracle/triage.py minimize ...` / `minimize-run ...`)
  python3 oracle/minimize.py minimize --binary build/fuzz/harnesses/<target> --input crash-<sha1> --out min.bin
  python3 oracle/minimize.py minimize-run out/runs/<run_id> [--build-dir build/fuzz] [--include-known]

`minimize` prints one JSON object. status:
  minimized          shorter input, same stack_hash 3/3                      -> <out> holds the minimized input
  already_minimal    libFuzzer found nothing shorter                         -> <out> is a copy of the original
  slipped            a shorter input crashed with a different stack_hash     -> <out> is the ORIGINAL, candidate in <out>.slipped
  not_reproduced     the original does not crash (ok / infra / timeout of the repro itself)
  stackless          crashes, but without a stack there is no hash to verify with (kept as is)
  skipped_slow       class timeout / oom / leak: too slow or flaky to minimize by default (--include-slow)
  skipped_known      matches oracle/known_signatures.json (--include-known)
`minimize-run` writes <run>/<target>/minimized/<orig_sha1>.{bin,json} for the representative artifact of every
finding in summary.json (known findings are skipped unless --include-known) and prints a JSON list.
Never writes into artifacts/ (those files keep the run.py / drop_from_corpus meaning).
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import triage  # noqa: E402

REPRO_TIMES = 3
SLOW_CLASSES = ("timeout", "oom", "leak")
NOT_A_FINDING = ("ok", "infra_error", "wall_timeout")


def sha1_file(path):
    with open(path, "rb") as f:
        return hashlib.sha1(f.read()).hexdigest()


def minimizer_env(dedup_token_length=3):
    env = dict(os.environ, **triage.load_sanitizer_env())
    # Auxiliary: with dedup tokens libFuzzer itself refuses a reduction that lands on another bug ("mismatch in dedup
    # tokens", seen on MAC 3E003E00: B would slip to A without it). The stack_hash check below does not depend on it.
    if dedup_token_length:
        env["ASAN_OPTIONS"] = env.get("ASAN_OPTIONS", "") + ":dedup_token_length=%d" % dedup_token_length
    return env


def run_libfuzzer_minimizer(binary, input_path, candidate, max_total_time, runs, outer_timeout, log_path,
                            dedup_token_length=3):
    """Returns the exit code, or 'timeout' when the outer wall-clock limit killed it (mandatory, see WSL2 note in
    contract §3.1: a sanitizer report can hang the process)."""
    cmd = [str(binary), "-minimize_crash=1", "-exact_artifact_path=%s" % candidate, "-timeout=10",
           "-rss_limit_mb=2048", "-error_exitcode=%d" % triage.EXIT_LIBFUZZER,
           "-timeout_exitcode=%d" % triage.EXIT_TIMEOUT]
    cmd += ["-runs=%d" % runs] if runs else ["-max_total_time=%d" % max_total_time]
    cmd.append(str(input_path))
    with open(log_path, "wb") as log:
        try:
            return subprocess.run(cmd, env=minimizer_env(dedup_token_length), stdout=log, stderr=subprocess.STDOUT,
                                  timeout=outer_timeout).returncode
        except subprocess.TimeoutExpired:
            return "timeout"


def minimize(binary, input_path, out_path, max_total_time=60, runs=None, include_slow=False, include_known=False,
             repro_timeout=25, grace=30, dedup_token_length=3):
    binary, input_path, out_path = str(binary), Path(input_path), Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    original, _ = triage.repro(binary, str(input_path), repro_timeout)
    result = {"input": str(input_path), "input_sha1": original["input_sha1"], "size": input_path.stat().st_size,
              "kind": original["kind"], "class": original["class"], "stack_hash": original["stack_hash"],
              "known": original["known"], "minimized": None, "minimized_sha1": None, "minimized_size": None,
              "repro": None, "status": None, "libfuzzer_exit": None, "libfuzzer_log": None}

    def finish(status, keep=True):
        result["status"] = status
        if keep and status != "minimized":
            shutil.copyfile(input_path, out_path)
            result["minimized"] = str(out_path)
            result["minimized_sha1"], result["minimized_size"] = result["input_sha1"], result["size"]
        return result

    if original["class"] in NOT_A_FINDING:
        return finish("not_reproduced", keep=False)
    if original["class"] in SLOW_CLASSES and not include_slow:
        return finish("skipped_slow", keep=False)
    if original["known"] and not include_known:
        return finish("skipped_known", keep=False)
    if original["stack_hash"] is None:
        return finish("stackless")

    candidate = out_path.with_name(out_path.name + ".candidate")
    candidate.unlink(missing_ok=True)
    log_path = out_path.with_name(out_path.name + ".libfuzzer.log")
    result["libfuzzer_log"] = str(log_path)
    result["libfuzzer_exit"] = run_libfuzzer_minimizer(binary, input_path, candidate, max_total_time, runs,
                                                       (max_total_time if not runs else 600) + grace, log_path,
                                                       dedup_token_length)
    if not candidate.exists() or candidate.stat().st_size >= input_path.stat().st_size:
        candidate.unlink(missing_ok=True)
        return finish("already_minimal")

    hashes = []
    for _ in range(REPRO_TIMES):
        again, _ = triage.repro(binary, str(candidate), repro_timeout)
        hashes.append(again["stack_hash"] if again["class"] == original["class"] else None)
    ok = sum(h == original["stack_hash"] for h in hashes)
    result["repro"] = "%d/%d" % (ok, REPRO_TIMES)
    if ok == REPRO_TIMES:
        candidate.replace(out_path)
        result.update(minimized=str(out_path), minimized_sha1=sha1_file(out_path),
                      minimized_size=out_path.stat().st_size, status="minimized")
        return result
    candidate.replace(out_path.with_name(out_path.name + ".slipped"))
    return finish("slipped")


def load_manifest(build_dir):
    rows = {}
    for line in (Path(build_dir) / "harnesses" / "manifest.tsv").read_text().splitlines()[1:]:
        if line.strip():
            name, _layer, path = line.split("\t")
            rows[name] = path
    return rows


def minimize_run(run_dir, build_dir, include_known=False, include_slow=False, max_total_time=60):
    run_dir = Path(run_dir)
    manifest = load_manifest(build_dir)
    results = []
    for summary in json.loads((run_dir / "summary.json").read_text()):
        target = summary["target"]
        for finding in summary["findings"]:
            artifact = finding.get("first_artifact")
            if not artifact:
                results.append({"target": target, "stack_hash": finding.get("stack_hash"), "status": "no_artifact"})
                continue
            artifact = Path(artifact) if Path(artifact).is_absolute() else run_dir / artifact
            if not artifact.is_file():
                results.append({"target": target, "stack_hash": finding.get("stack_hash"), "status": "artifact_missing",
                                "input": str(artifact)})
                continue
            if target not in manifest:
                results.append({"target": target, "status": "binary_not_in_manifest"})
                continue
            out_dir = run_dir / target / "minimized"
            sha = sha1_file(artifact)
            r = minimize(manifest[target], artifact, out_dir / (sha + ".bin"), max_total_time=max_total_time,
                         include_known=include_known, include_slow=include_slow)
            r["target"] = target
            (out_dir / (sha + ".json")).write_text(json.dumps(r, indent=2, ensure_ascii=False))
            results.append(r)
    return results


def add_arguments(sub):
    m = sub.add_parser("minimize", help="minimize one crash input and verify the stack_hash")
    m.add_argument("--binary", required=True)
    m.add_argument("--input", required=True)
    m.add_argument("--out", required=True)
    m.add_argument("--max-total-time", type=int, default=60, help="libFuzzer minimization time limit (s)")
    m.add_argument("--runs", type=int, default=0, help="use -runs=N instead of a time limit")
    m.add_argument("--include-slow", action="store_true", help="also minimize timeout / oom / leak findings")
    m.add_argument("--include-known", action="store_true", help="also minimize findings matching known_signatures.json")
    m.add_argument("--dedup-token-length", type=int, default=3,
                   help="ASAN_OPTIONS dedup_token_length for the libFuzzer step (0 = off; the stack_hash check stays)")
    r = sub.add_parser("minimize-run", help="minimize the representative artifact of every finding of a run")
    r.add_argument("run_dir")
    r.add_argument("--build-dir", default=str(triage.ORACLE_DIR.parent / "build" / "fuzz"))
    r.add_argument("--max-total-time", type=int, default=60)
    r.add_argument("--include-slow", action="store_true")
    r.add_argument("--include-known", action="store_true")


def dispatch(args):
    if args.cmd == "minimize":
        out = minimize(args.binary, args.input, args.out, args.max_total_time, args.runs or None,
                       args.include_slow, args.include_known, dedup_token_length=args.dedup_token_length)
    else:
        out = minimize_run(args.run_dir, args.build_dir, args.include_known, args.include_slow, args.max_total_time)
    print(json.dumps(out, ensure_ascii=False))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_arguments(ap.add_subparsers(dest="cmd", required=True))
    return dispatch(ap.parse_args())


if __name__ == "__main__":
    sys.exit(main())
