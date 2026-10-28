#!/usr/bin/env python3
"""Crash input minimization for OCUDU_Fuzz (owner: R1, M3 "크래시 최소화 + dedup").

Shrinks a crashing input with libFuzzer's `-minimize_crash=1` and VERIFIES the result with the oracle: the minimized
input must reproduce the same stack_hash (kind + top frames) three times, otherwise the original input is kept.
libFuzzer's own dedup check needs sanitizer `dedup_token_length`, which oracle/sanitizer.env does not set, so it is
switched on as an auxiliary guard (--dedup-token-length); the stack_hash check here is what we rely on.

Usage (also available as `python3 oracle/triage.py minimize ...` / `minimize-run ...`)
  python3 oracle/minimize.py minimize --binary build/fuzz/harnesses/<target> --input crash-<sha1> --out min.bin
  python3 oracle/minimize.py minimize-run out/runs/<run_id> [--build-dir build/fuzz] [--include-known]

`minimize` prints one JSON object. status (and `reason`):
  minimized               shorter input, same stack_hash 3/3                -> <out> holds the minimized input
  already_minimal         libFuzzer ran normally (exit 0, "caused a crash") and produced nothing shorter -> <out> is a copy
                          of the original; reason: no_shorter_input ("failed to minimize beyond") | no_candidate
  stopped_dedup_mismatch  libFuzzer refused a reduction that looked like a different bug ("mismatch in dedup tokens")
                                                                            -> <out> is a copy of the original
  original_not_crashing   libFuzzer exit 1 + "ERROR: the input ... did not crash" -> <out> is a copy of the original
  minimizer_timeout       the overall deadline killed the process group and there was no shorter candidate to verify
                                                                            -> <out> is a copy of the original
  minimizer_error         anything else: exit code other than 0 / 1, exit 1 without the "did not crash" message (bad flag,
                          missing input...), a killed process, or no "caused a crash" line; reason holds the exit code
                          and the last log line                             -> <out> is a copy of the original
(If the deadline expired but a shorter candidate had already been written it is verified like any other: the status is
then minimized / slipped / flaky and `libfuzzer_exit` says "timeout".)
  slipped                 a shorter input never reproduced the stack_hash (0/3) -> <out> is the ORIGINAL, candidate in <out>.slipped
  flaky                   the shorter input reproduced it only 1-2 of 3 times   -> <out> is the ORIGINAL, candidate in <out>.flaky
  not_reproduced          the original does not crash (ok / infra / timeout of the repro itself)
  stackless               crashes, but without a stack there is no hash to verify with (kept as is)
  skipped_slow            class timeout / oom / leak: too slow or flaky to minimize by default (--include-slow)
  skipped_known           matches oracle/known_signatures.json (--include-known)
The JSON also records the libFuzzer `-seed`, the step limit, `custom_mutator` (see below) and the libFuzzer exit code/log.

Time limits: libFuzzer applies -max_total_time to EACH minimization step and keeps going while a step shrinks the input,
so this tool owns the overall deadline: max_steps x per-step time + grace (--max-steps, default 10; with --runs: 600 s +
grace). On expiry the whole process group (libFuzzer and its step children) is killed (SIGKILL) — an outer limit is
mandatory because a sanitizer report can hang the process (contract §3.1, WSL2).

Field-aware binaries: libFuzzer's minimizer mutates with the binary's own mutation machinery, which is the custom mutator
when LLVMFuzzerCustomMutator is defined (from libFuzzer's behaviour as remembered; its source is not in this container —
[추정]). The JSON records `custom_mutator: true` for such binaries. Prefer minimizing with the baseline binary of the same
logical target (same parser, plain mutations); the stack_hash found on one binary can be re-checked on the other with
`triage.py repro`.

`minimize-run` writes <run>/<target>/minimized/<orig_sha1>.{bin,json} for the representative artifact of every
finding in summary.json (known findings are skipped unless --include-known) and prints a JSON list. The build directory
defaults to the one recorded in the run's run.json; the finding's stack_hash from summary.json is recorded as
`finding_stack_hash` and a mismatch with the re-run hash is reported in `warnings`.
Never writes into artifacts/ (those files keep the run.py / drop_from_corpus meaning).
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import triage  # noqa: E402

REPO_ROOT = triage.ORACLE_DIR.parent        # run.json may record a build_dir relative to the repository root
REPRO_TIMES = 3
SLOW_CLASSES = ("timeout", "oom", "leak")
NOT_A_FINDING = ("ok", "infra_error", "wall_timeout")
DID_NOT_CRASH_RE = re.compile(r"^ERROR: the input .* did not crash", re.M)   # libFuzzer 18 -minimize_crash, exit code 1
DEFAULT_MAX_STEPS = 10
DEFAULT_SEED = 1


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


def has_custom_mutator(binary):
    """True/False from nm, None when it cannot be told (not ELF / nm failed / stripped)."""
    try:
        with open(binary, "rb") as f:
            if f.read(4) != b"\x7fELF":
                return None
        p = subprocess.run(["nm", "--defined-only", str(binary)], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    rows = [line.split() for line in p.stdout.splitlines()]
    if p.returncode != 0 or not any(len(r) == 3 for r in rows):
        return None
    return any(len(r) == 3 and r[2] == "LLVMFuzzerCustomMutator" and r[1] in "TtWw" for r in rows)


def kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        proc.kill()
    proc.wait()


def run_libfuzzer_minimizer(binary, input_path, candidate, max_total_time, runs, deadline_s, log_path,
                            dedup_token_length=3, seed=DEFAULT_SEED):
    """Returns the exit code, or 'timeout' when the overall deadline killed the process group."""
    cmd = [str(binary), "-minimize_crash=1", "-exact_artifact_path=%s" % candidate, "-timeout=10",
           "-rss_limit_mb=2048", "-error_exitcode=%d" % triage.EXIT_LIBFUZZER,
           "-timeout_exitcode=%d" % triage.EXIT_TIMEOUT, "-seed=%d" % seed]
    cmd += ["-runs=%d" % runs] if runs else ["-max_total_time=%d" % max_total_time]
    cmd.append(str(input_path))
    with open(log_path, "wb") as log:
        # own session/process group: the step children libFuzzer starts must die with it
        proc = subprocess.Popen(cmd, env=minimizer_env(dedup_token_length), stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True)
        try:
            return proc.wait(timeout=deadline_s)
        except subprocess.TimeoutExpired:
            kill_group(proc)
            return "timeout"
        except BaseException:
            kill_group(proc)
            raise


def read_log(path):
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return ""


def minimize(binary, input_path, out_path, max_total_time=60, runs=None, include_slow=False, include_known=False,
             repro_timeout=25, grace=30, dedup_token_length=3, seed=DEFAULT_SEED, max_steps=DEFAULT_MAX_STEPS):
    binary, input_path, out_path = str(binary), Path(input_path), Path(out_path)
    if runs is not None and runs < 1:
        raise ValueError("--runs must be >= 1")
    if runs is None and max_total_time < 1:
        raise ValueError("--max-total-time must be >= 1 (libFuzzer needs -runs or -max_total_time)")
    if max_steps < 1:
        raise ValueError("--max-steps must be >= 1")
    if not input_path.is_file():
        raise ValueError("input not found: %s" % input_path)
    if out_path.resolve() == input_path.resolve():
        raise ValueError("--out must differ from --input (the original is kept and must not be overwritten)")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    for stale in (".slipped", ".flaky", ".candidate"):          # results of a previous run must not be mistaken for this one
        out_path.with_name(out_path.name + stale).unlink(missing_ok=True)
    original, _ = triage.repro(binary, str(input_path), repro_timeout)
    result = {"input": str(input_path), "input_sha1": original["input_sha1"], "size": input_path.stat().st_size,
              "kind": original["kind"], "class": original["class"], "stack_hash": original["stack_hash"],
              "known": original["known"], "minimized": None, "minimized_sha1": None, "minimized_size": None,
              "repro": None, "status": None, "reason": None, "libfuzzer_exit": None, "libfuzzer_log": None,
              "seed": seed, "max_steps": max_steps, "max_total_time_per_step": max_total_time,
              "custom_mutator": has_custom_mutator(binary), "warnings": []}

    def finish(status, keep=True, reason=None):
        result["status"], result["reason"] = status, reason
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
    if result["custom_mutator"]:
        result["warnings"].append("custom_mutator: the minimizer mutates with LLVMFuzzerCustomMutator; consider the "
                                  "baseline binary of the same target")

    candidate = out_path.with_name(out_path.name + ".candidate")
    candidate.unlink(missing_ok=True)
    log_path = out_path.with_name(out_path.name + ".libfuzzer.log")
    result["libfuzzer_log"] = str(log_path)
    deadline = (600 if runs else max_total_time * max_steps) + grace
    result["libfuzzer_exit"] = run_libfuzzer_minimizer(binary, input_path, candidate, max_total_time, runs, deadline,
                                                       log_path, dedup_token_length, seed)
    log = read_log(log_path)
    exit_code = result["libfuzzer_exit"]
    shorter = candidate.exists() and candidate.stat().st_size < input_path.stat().st_size
    if not shorter:
        candidate.unlink(missing_ok=True)
        if exit_code == "timeout":
            return finish("minimizer_timeout", reason="killed at the overall deadline (%ds), nothing shorter written"
                          % deadline)
        if "mismatch in dedup tokens" in log:
            return finish("stopped_dedup_mismatch", reason="libFuzzer: mismatch in dedup tokens")
        if exit_code == 1 and DID_NOT_CRASH_RE.search(log):
            return finish("original_not_crashing", reason="libFuzzer: the input did not crash")
        if exit_code == 0 and "caused a crash" in log:
            return finish("already_minimal", reason="no_shorter_input" if "failed to minimize beyond" in log
                          else "no_candidate")
        last = next((line for line in reversed(log.splitlines()) if line.strip()), "")
        return finish("minimizer_error", reason="exit %s; last log line: %s" % (exit_code, last[:200]))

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
    suffix = ".flaky" if ok else ".slipped"          # 1-2 of 3: unstable; 0 of 3: another bug
    candidate.replace(out_path.with_name(out_path.name + suffix))
    return finish("flaky" if ok else "slipped")


def load_manifest(build_dir):
    rows = {}
    for line in (Path(build_dir) / "harnesses" / "manifest.tsv").read_text().splitlines()[1:]:
        if line.strip():
            name, _layer, path = line.split("\t")
            rows[name] = path
    return rows


def run_build_dir(run_dir):
    """build_dir recorded by run.py in run.json (args.build_dir), or None."""
    try:
        return json.loads((Path(run_dir) / "run.json").read_text())["args"]["build_dir"]
    except (OSError, KeyError, ValueError):
        return None


def minimize_run(run_dir, build_dir=None, include_known=False, include_slow=False, max_total_time=60,
                 dedup_token_length=3, seed=DEFAULT_SEED, max_steps=DEFAULT_MAX_STEPS):
    run_dir = Path(run_dir)
    recorded = None if build_dir else run_build_dir(run_dir)
    build_dir = build_dir or recorded or str(REPO_ROOT / "build" / "fuzz")
    if recorded and not Path(recorded).is_absolute():
        build_dir = str(REPO_ROOT / recorded)                    # relative to the repository root, not to the cwd
    if not (Path(build_dir) / "harnesses" / "manifest.tsv").is_file():
        raise ValueError("no harnesses/manifest.tsv under build dir %s%s; pass --build-dir" %
                         (build_dir, " (from run.json: %s)" % recorded if recorded else ""))
    manifest = load_manifest(build_dir)
    results = []
    for summary in json.loads((run_dir / "summary.json").read_text()):
        target = summary["target"]
        for finding in summary["findings"]:
            artifact = finding.get("first_artifact")
            base = {"target": target, "finding_stack_hash": finding.get("stack_hash"), "build_dir": str(build_dir)}
            if not artifact:
                results.append(dict(base, status="no_artifact"))
                continue
            artifact = Path(artifact) if Path(artifact).is_absolute() else run_dir / artifact
            if not artifact.is_file():
                results.append(dict(base, status="artifact_missing", input=str(artifact)))
                continue
            if target not in manifest:
                results.append(dict(base, status="binary_not_in_manifest"))
                continue
            out_dir = run_dir / target / "minimized"
            sha = sha1_file(artifact)
            r = minimize(manifest[target], artifact, out_dir / (sha + ".bin"), max_total_time=max_total_time,
                         include_known=include_known, include_slow=include_slow,
                         dedup_token_length=dedup_token_length, seed=seed, max_steps=max_steps)
            r.update(base)
            if r["stack_hash"] and base["finding_stack_hash"] and r["stack_hash"] != base["finding_stack_hash"]:
                r["warnings"].append("stack_hash_mismatch: the artifact reproduced %s but summary.json recorded %s "
                                     "(different build? hashes of different build flags are not comparable)" %
                                     (r["stack_hash"], base["finding_stack_hash"]))
            (out_dir / (sha + ".json")).write_text(json.dumps(r, indent=2, ensure_ascii=False))
            results.append(r)
    return results


def add_arguments(sub):
    def common(p):
        p.add_argument("--max-total-time", type=int, default=60,
                       help="libFuzzer -max_total_time PER minimization step (s); the overall deadline is "
                            "max-steps x this + 30 s")
        p.add_argument("--max-steps", type=int, default=DEFAULT_MAX_STEPS,
                       help="steps assumed when computing the overall deadline (libFuzzer repeats steps while they shrink)")
        p.add_argument("--seed", type=int, default=DEFAULT_SEED, help="libFuzzer -seed of the minimizer (recorded)")
        p.add_argument("--include-slow", action="store_true", help="also minimize timeout / oom / leak findings")
        p.add_argument("--include-known", action="store_true",
                       help="also minimize findings matching known_signatures.json")
        p.add_argument("--dedup-token-length", type=int, default=3,
                       help="ASAN_OPTIONS dedup_token_length for the libFuzzer step (0 = off; the stack_hash check stays)")
    m = sub.add_parser("minimize", help="minimize one crash input and verify the stack_hash")
    m.add_argument("--binary", required=True)
    m.add_argument("--input", required=True)
    m.add_argument("--out", required=True)
    m.add_argument("--runs", type=int, default=0, help="use -runs=N instead of a time limit")
    common(m)
    r = sub.add_parser("minimize-run", help="minimize the representative artifact of every finding of a run")
    r.add_argument("run_dir")
    r.add_argument("--build-dir", default=None, help="default: the build_dir recorded in <run_dir>/run.json")
    common(r)


def dispatch(args):
    try:
        return _dispatch(args)
    except ValueError as exc:
        sys.stderr.write("ERROR: %s\n" % exc)
        return 2


def _dispatch(args):
    if args.cmd == "minimize":
        out = minimize(args.binary, args.input, args.out, args.max_total_time, args.runs or None,
                       args.include_slow, args.include_known, dedup_token_length=args.dedup_token_length,
                       seed=args.seed, max_steps=args.max_steps)
    else:
        out = minimize_run(args.run_dir, args.build_dir, args.include_known, args.include_slow, args.max_total_time,
                           args.dedup_token_length, args.seed, args.max_steps)
    print(json.dumps(out, ensure_ascii=False))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_arguments(ap.add_subparsers(dest="cmd", required=True))
    return dispatch(ap.parse_args())


if __name__ == "__main__":
    sys.exit(main())
