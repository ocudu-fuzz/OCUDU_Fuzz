#!/usr/bin/env python3
"""Crash classification for OCUDU_Fuzz harness runs (owner: R1).

Implements the oracle side of docs/contracts/harness-runner.md:
  exit code + libFuzzer/sanitizer log  ->  class, kind, top frames, stack_hash, known signature

Usage
  # classify an existing run log
  python3 oracle/triage.py classify --log fuzzer.log --exit-code 86
  # re-run one input against a harness and classify it (reproduction / dedup check)
  python3 oracle/triage.py repro --binary build/fuzz/harnesses/<target> --input crash-<sha1>
  # shrink a crash input and verify the stack_hash is unchanged (oracle/minimize.py)
  python3 oracle/triage.py minimize --binary build/fuzz/harnesses/<target> --input crash-<sha1> --out min.bin

Both print one JSON object (the "triage" part of the run record).
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ORACLE_DIR = Path(__file__).resolve().parent
SANITIZER_ENV = ORACLE_DIR / "sanitizer.env"
KNOWN_SIGNATURES = ORACLE_DIR / "known_signatures.json"

# Exit codes fixed by the contract (verified with harness/common/contract_probe).
EXIT_OK = 0
EXIT_SANITIZER = 86      # ASAN_OPTIONS / UBSAN_OPTIONS exitcode
EXIT_LIBFUZZER = 77      # libFuzzer -error_exitcode: leak, deadly signal, fuzz target exited, ...
EXIT_TIMEOUT = 70        # libFuzzer -timeout_exitcode
EXIT_OOM = 71            # libFuzzer out-of-memory (rss / malloc limit), not configurable
EXIT_WALL_TIMEOUT = 124  # runner killed the process (wall-clock limit)
WALL_TIMEOUT_CODES = (EXIT_WALL_TIMEOUT, -9, 137)

STACK_DEPTH = 3          # frames that make up a signature

# Report header lines that the sanitizer / libFuzzer print *before* unwinding the stack. When the process is
# killed by the wall clock after one of them (seen on WSL2: the report stops before the stack trace), the
# finding is still classified from this line instead of being lost as wall_timeout (contract §3.1).
# Anchored at the start of a line ("==<pid>==ERROR: ..." / "==<pid>== ERROR: libFuzzer: ...").
REPORT_RE = re.compile(r"^(?:==\d+==\s*)?ERROR: (AddressSanitizer|LeakSanitizer|UndefinedBehaviorSanitizer|libFuzzer):"
                       r" (.+)$", re.M)
SALVAGE_WARNING = "report_despite_kill"
# ASan header lines whose first word differs from the SUMMARY kind (compiler-rt asan_errors.cpp wording).
ASAN_HEADER_KINDS = (("attempting double-free", "double-free"), ("attempting free on address", "bad-free"),
                     ("attempting to call malloc_usable_size()", "bad-malloc-usable-size"),
                     ("attempting to call __sanitizer_get_allocated_size()", "bad-sanitizer-get-allocated-size"),
                     ("requested allocation size", "allocation-size-too-big"),
                     ("allocator is out of memory", "out-of-memory"),
                     ("calloc parameters overflow", "calloc-overflow"),
                     ("reallocarray parameters overflow", "reallocarray-overflow"),
                     ("pvalloc parameters overflow", "pvalloc-overflow"),
                     ("invalid allocation alignment", "invalid-allocation-alignment"),
                     ("invalid alignment requested in aligned_alloc", "invalid-aligned-alloc-alignment"),
                     ("invalid alignment requested in posix_memalign", "invalid-posix-memalign-alignment"),
                     ("specified RSS limit exceeded", "rss-limit-exceeded"))
# libFuzzer headers whose SUMMARY text differs (checked with a real libFuzzer 18 target, 2026-10-23).
LIBFUZZER_HEADER_KINDS = (("fuzz target overwrites its const input", "overwrites-const-input"),)
# SUMMARY tools that belong to a header tool (a leak header is followed by "SUMMARY: AddressSanitizer: N byte(s) leaked").
SUMMARY_TOOLS = {"AddressSanitizer": {"AddressSanitizer"}, "LeakSanitizer": {"AddressSanitizer"},
                 "UndefinedBehaviorSanitizer": {"UndefinedBehaviorSanitizer"}, "libFuzzer": {"libFuzzer"}}
# Class implied by a salvaged kind (same split as the exit codes 86 / 77 / 70 / 71 in contract §3).
SALVAGE_CLASSES = {"lsan:leak": "leak", "asan:abrt": "abort", "libfuzzer:timeout": "timeout",
                   "libfuzzer:out-of-memory": "oom", "libfuzzer:fuzz-target-exited": "target_exited",
                   "libfuzzer:deadly-signal": "deadly_signal"}

FRAME_RE = re.compile(r"^\s*#(\d+) 0x[0-9a-f]+ in (.+?) (/\S+?):(\d+)(?::\d+)?\s*$")
FRAME_NOLINE_RE = re.compile(r"^\s*#(\d+) 0x[0-9a-f]+ in (.+?) (/\S+)\s*$")  # inlined frame without line info
FRAME_NOSRC_RE = re.compile(r"^\s*#(\d+) 0x[0-9a-f]+ in (.+?) \((\S+?)\+0x[0-9a-f]+\)")
SUMMARY_RE = re.compile(r"^SUMMARY: (\w+): (.+)$", re.M)
# UBSan report line: "<file>:<line>[:<col>]: runtime error: ...", "<unknown>: ..." or "(<module>+0x<off>): ...".
# The location may contain spaces or be relative; the line must not start with whitespace or '#' (stack frames, status).
# The location part may contain spaces and ':' (C:/...), but never ': ' (colon + space), so a message such as
# "INFO: parse at off:12: runtime error: x" is not a UBSan line.
UBSAN_RE = re.compile(r"^(?:(?:[^\s#:]|:(?! ))(?:[^:\n]|:(?! ))*?:\d+(?::\d+)?|<unknown>|\(\S+\+0x[0-9a-f]+\)): runtime error: (.+)$",
                      re.M)
ARTIFACT_RE = re.compile(r"Test unit written to (\S+)")
STATUS_RE = re.compile(r"^#(\d+)\s+\S+\s+cov: (\d+) ft: (\d+) corp: (\d+)/\S+.*?exec/s: (\d+)(?: rss: (\d+)Mb)?", re.M)
STAT_RE = re.compile(r"^stat::(\w+):\s+(\d+)", re.M)

# Frames that belong to the sanitizer / libFuzzer / libc runtime, never to the bug.
RUNTIME_FUNC_PREFIXES = ("__asan", "__ubsan", "__lsan", "__sanitizer", "__interceptor", "__libc_", "fuzzer::",
                         "___interceptor")
RUNTIME_FUNCS = {"malloc", "calloc", "realloc", "free", "abort", "raise", "pthread_kill", "gsignal",
                 "operator new", "operator new[]", "operator delete", "operator delete[]", "main", "_start"}
RUNTIME_PATH_PARTS = ("compiler-rt", "/sanitizer_common/", "libc.so", "libstdc++", "/fuzzer/Fuzzer", "ld-linux")


def load_sanitizer_env(path=SANITIZER_ENV):
    env = {}
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip()
    return env


def _strip_params(func):
    """'ns::f(int, char) const' -> 'ns::f'. Keeps '(anonymous namespace)' prefixes intact."""
    func = re.sub(r"\s+const$", "", func.strip())
    if not func.endswith(")"):
        return func
    depth = 0
    for i in range(len(func) - 1, -1, -1):
        if func[i] == ")":
            depth += 1
        elif func[i] == "(":
            depth -= 1
            if depth == 0:
                return func[:i] if i > 0 else func
    return func


def _is_runtime(func, path):
    name = _strip_params(func)
    if name.startswith(RUNTIME_FUNC_PREFIXES) or name in RUNTIME_FUNCS:
        return True
    return any(part in path for part in RUNTIME_PATH_PARTS)


def first_stack(log):
    """Frames of the first stack trace in the report, as dicts {func, file, line}."""
    frames, started = [], False
    for line in log.splitlines():
        m = FRAME_RE.match(line)
        n = None if m else (FRAME_NOLINE_RE.match(line) or FRAME_NOSRC_RE.match(line))
        if m or n:
            idx = int((m or n).group(1))
            if started and idx == 0:
                break  # next stack (e.g. "allocated by thread T0 here")
            started = True
            if m:
                frames.append({"func": m.group(2), "file": m.group(3), "line": int(m.group(4))})
            else:
                frames.append({"func": n.group(2), "file": n.group(3), "line": 0})
        elif started and line.strip() and not line.startswith("    #"):
            break
    return frames


def signature_frames(frames):
    """Top STACK_DEPTH non-runtime frames above LLVMFuzzerTestOneInput, as 'func@file:line'."""
    picked = []
    for f in frames:
        if _strip_params(f["func"]) == "LLVMFuzzerTestOneInput":
            break
        if _is_runtime(f["func"], f["file"]):
            continue
        picked.append(f)
    if not picked:  # bug inside the harness function itself
        picked = [f for f in frames if not _is_runtime(f["func"], f["file"])]
    return ["%s@%s:%d" % (_strip_params(f["func"]), os.path.basename(f["file"]), f["line"])
            for f in picked[:STACK_DEPTH]]


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _ubsan_kind(message):
    msg = re.split(r":| of type | for type ", message)[0]
    msg = re.sub(r"\d+|'[^']*'", "", msg)
    return "ubsan:" + _slug(msg)


def kind_of(log, tools=None):
    """Normalized bug kind, e.g. 'asan:heap-buffer-overflow', 'ubsan:member-call-on-null-pointer'.

    tools: only use SUMMARY lines of these tools (and skip the LeakSanitizer fallback); used for a cut-off report,
    where a later SUMMARY of another tool (e.g. libFuzzer's timeout) must not replace the selected header."""
    ub = UBSAN_RE.search(log)
    summaries = [(tool, rest) for tool, rest in SUMMARY_RE.findall(log) if tools is None or tool in tools]
    if ub and any(tool == "UndefinedBehaviorSanitizer" for tool, _ in summaries):
        return _ubsan_kind(ub.group(1))
    for tool, rest in summaries:
        if tool == "AddressSanitizer":
            if "leaked in" in rest:
                return "lsan:leak"
            return "asan:" + _slug(rest.split()[0])
        if tool == "libFuzzer":
            return "libfuzzer:" + _slug(rest)
    if tools is None and "ERROR: LeakSanitizer" in log:
        return "lsan:leak"
    return None


def complete_lines(log):
    """Drop a last line cut off by the kill (no trailing newline): it may hold a half-written path or word."""
    return log if log.endswith("\n") else log[:log.rfind("\n") + 1]


def report_header(log):
    """(kind, header line, SUMMARY tools) of the first sanitizer / libFuzzer report header, or (None, None, None).

    Used only for logs that stop before the SUMMARY line. Kinds are normalized to what kind_of() returns for a
    complete report, so a salvaged finding and a complete one of the same bug get the same kind."""
    hits = [m for m in (REPORT_RE.search(log), UBSAN_RE.search(log)) if m]
    if not hits:
        return None, None, None
    m = min(hits, key=lambda h: h.start())
    line = log[log.rfind("\n", 0, m.start()) + 1:m.end()].strip()
    if m.re is UBSAN_RE:
        return _ubsan_kind(m.group(1)), line, SUMMARY_TOOLS["UndefinedBehaviorSanitizer"]
    tool, rest = m.groups()
    if tool == "LeakSanitizer":
        return "lsan:leak", line, SUMMARY_TOOLS[tool]
    if tool == "libFuzzer":  # 'timeout after 11 seconds', 'out-of-memory (malloc(4294967296))'
        head = next((k for prefix, k in LIBFUZZER_HEADER_KINDS if rest.startswith(prefix)), None)
        return "libfuzzer:" + (head or _slug(re.split(r" after | \(", rest)[0])), line, SUMMARY_TOOLS[tool]
    head = next((k for prefix, k in ASAN_HEADER_KINDS if rest.startswith(prefix)), None)
    prefix = "asan:" if tool == "AddressSanitizer" else "ubsan:"
    return prefix + (head or _slug(rest.split()[0])), line, SUMMARY_TOOLS[tool]


def classify(exit_code, log):
    kind = kind_of(log)
    warnings = []
    if exit_code == EXIT_OK:
        cls = "ok"
    elif exit_code == EXIT_SANITIZER:
        if kind == "lsan:leak":
            cls = "leak"
        elif kind == "asan:abrt":
            cls = "abort"
        else:
            cls = "sanitizer"
    elif exit_code == EXIT_LIBFUZZER:
        cls = {"lsan:leak": "leak",
               "libfuzzer:fuzz-target-exited": "target_exited",
               "libfuzzer:deadly-signal": "deadly_signal"}.get(kind, "libfuzzer")
    elif exit_code == EXIT_TIMEOUT:
        cls = "timeout"
    elif exit_code == EXIT_OOM:
        cls = "oom"
    elif exit_code in WALL_TIMEOUT_CODES:
        cls = "wall_timeout"
        text = complete_lines(log)
        salvaged, header, summary_tools = report_header(text)
        if salvaged:
            # Killed after the report header was printed: the finding is real, only the report is cut off.
            # A SUMMARY line is used only if it belongs to the same tool as the selected header.
            kind = kind_of(text, summary_tools) or salvaged
            cls = SALVAGE_CLASSES.get(kind) or ("libfuzzer" if kind.startswith("libfuzzer:") else "sanitizer")
            warnings.append("%s: exit %d after '%s'" % (SALVAGE_WARNING, exit_code, header[:200]))
    else:
        cls = "infra_error"
        if kind and (kind.startswith("asan:") or kind.startswith("ubsan:")):
            # Default sanitizer exitcode is 1: the run did not use oracle/sanitizer.env.
            cls = "sanitizer"
            warnings.append("contract_violation: sanitizer report with exit code %d (sanitizer.env not applied?)"
                            % exit_code)
    return cls, kind, warnings


def stack_hash(kind, frames):
    if not frames:
        return None
    return hashlib.sha1(("%s|%s" % (kind, "|".join(frames))).encode()).hexdigest()[:16]


def load_known(path=KNOWN_SIGNATURES):
    if not Path(path).exists():
        return []
    return json.loads(Path(path).read_text()).get("signatures", [])


def _frame_matches(pattern, frame):
    """'func@file:line' matches exactly; 'func@file' (no line) matches any line of that function."""
    if pattern == frame:
        return True
    head, _, line = frame.rpartition(":")
    return line.isdigit() and pattern == head


def match_known(frames, known):
    """Returns the id of the first known signature whose 'frames_all' patterns all appear in the top frames.

    The bug kind is deliberately not part of the match: with ASan+UBSan the same defect is reported by
    either sanitizer depending on build flags (see oracle/noise-baseline.md)."""
    for sig in known:
        patterns = sig.get("frames_all", [])
        if patterns and all(any(_frame_matches(p, f) for f in frames) for p in patterns):
            return sig["id"]
    return None


def parse_stats(log):
    stats = {}
    statuses = STATUS_RE.findall(log)
    if statuses:
        execs, cov, ft, corp, eps, rss = statuses[-1]
        stats.update(execs=int(execs), cov=int(cov), ft=int(ft), corpus=int(corp), exec_per_sec=int(eps))
        if rss:
            stats["rss_mb"] = int(rss)
    final = dict((k, int(v)) for k, v in STAT_RE.findall(log))
    if "number_of_executed_units" in final:
        stats["execs"] = final["number_of_executed_units"]
    if "average_exec_per_sec" in final:
        stats["exec_per_sec"] = final["average_exec_per_sec"]
    if "peak_rss_mb" in final:
        stats["rss_mb"] = final["peak_rss_mb"]
    if "new_units_added" in final:
        stats["new_units"] = final["new_units_added"]
    return stats


def final_execs(log):
    """Executed inputs as counted by libFuzzer itself (final stats, stat::number_of_executed_units) when the log
    holds exactly one such line, else None.

    One libFuzzer process prints the line once, when it ends on its own with -print_final_stats=1. Measured with
    r1_contract_probe for the ten selftest modes (normal end and each finding class).
    None means the log is not one complete count:
    - no line: the process was killed, or it left through a path that prints no stats (for example
      -exit_on_item, or a later -print_final_stats=0 in --libfuzzer-arg). parse_stats() then only has the last
      status line, which can lag behind the real count.
    - several lines: with -jobs=N the parent copies each job's log into its own output (measured with -jobs=2:
      one line per job). A job that was killed leaves no line, so the lines cannot be trusted to add up to the
      whole segment."""
    counts = [int(value) for key, value in STAT_RE.findall(log) if key == "number_of_executed_units"]
    return counts[0] if len(counts) == 1 else None


def triage(exit_code, log, known=None):
    cls, kind, warnings = classify(exit_code, log)
    result = {"exit_code": exit_code, "class": cls, "kind": kind, "frames": [], "stack_hash": None,
              "known": None, "artifact": None, "stats": parse_stats(log), "warnings": warnings}
    if cls not in ("ok", "infra_error", "wall_timeout"):
        salvaged = exit_code in WALL_TIMEOUT_CODES
        raw = first_stack(complete_lines(log) if salvaged else log)
        frames = signature_frames(raw)
        result["frames"] = frames
        result["stack_hash"] = stack_hash(kind, frames)
        if salvaged and not (len(frames) >= STACK_DEPTH or
                             any(_strip_params(f["func"]) == "LLVMFuzzerTestOneInput" for f in raw)):
            # Stack cut off before the signature was complete: a hash of fewer frames would split one bug into
            # several. Keep the frames for reading, dedup by kind (stack_hash null, as for stackless findings).
            result["stack_hash"] = None
        result["known"] = match_known(frames, load_known() if known is None else known)
    m = ARTIFACT_RE.search(log)
    if m:
        result["artifact"] = m.group(1)
    return result


def repro(binary, input_path, timeout_s=25):
    env = dict(os.environ, **load_sanitizer_env())
    cmd = [binary, "-runs=1", "-timeout=10", "-rss_limit_mb=2048",
           "-error_exitcode=%d" % EXIT_LIBFUZZER, "-timeout_exitcode=%d" % EXIT_TIMEOUT, input_path]
    try:
        p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout_s)
        code, log = p.returncode, p.stdout.decode(errors="replace")
    except subprocess.TimeoutExpired as e:
        code, log = EXIT_WALL_TIMEOUT, (e.stdout or b"").decode(errors="replace")
    out = triage(code, log)
    out["input"] = input_path
    with open(input_path, "rb") as f:
        out["input_sha1"] = hashlib.sha1(f.read()).hexdigest()
    return out, log


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("classify")
    c.add_argument("--log", required=True)
    c.add_argument("--exit-code", type=int, required=True)
    r = sub.add_parser("repro")
    r.add_argument("--binary", required=True)
    r.add_argument("--input", required=True)
    r.add_argument("--show-log", action="store_true")
    import minimize  # crash minimization lives in oracle/minimize.py ("minimize", "minimize-run")
    minimize.add_arguments(sub)
    args = ap.parse_args()

    if args.cmd in ("minimize", "minimize-run"):
        sys.exit(minimize.dispatch(args))
    if args.cmd == "classify":
        print(json.dumps(triage(args.exit_code, Path(args.log).read_text(errors="replace")), ensure_ascii=False))
    else:
        out, log = repro(args.binary, args.input)
        if args.show_log:
            sys.stderr.write(log)
        print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
