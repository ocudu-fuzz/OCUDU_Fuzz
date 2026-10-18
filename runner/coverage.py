#!/usr/bin/env python3
"""llvm-cov coverage of MAC/RLC sources for a fuzzing corpus (owner: R1).

Replays a corpus through the coverage build (BUILD_MODE=coverage ./scripts/build.sh) and reports
line / branch / function / region coverage restricted to the target layer's sources, as defined in
R4's metrics definition ("llvm-cov 기준, MAC/RLC 대상 파일 한정").

Examples
  # corpus produced by a runner run (out/runs/<run_id>/<target>/corpus)
  python3 runner/coverage.py --run-dir out/runs/20261012-120000
  # seeds only
  python3 runner/coverage.py --corpus-root corpus --targets rlc_um_data_sn6_fuzzer
  # also write an HTML report per target
  python3 runner/coverage.py --run-dir out/runs/<id> --html

Writes <out>/coverage.json (and <run-dir>/coverage.json when --run-dir is given).

Scope: a layer's sources are third_party/ocudu/lib/<layer>/ (mac -> lib/mac, rlc -> lib/rlc). Only files
compiled into the harness binary count, so the denominator is "code the harness links", per target.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LLVM_BIN = Path(os.environ.get("LLVM_BIN", "/usr/lib/llvm-18/bin"))
SCOPES = {"mac": "lib/mac", "rlc": "lib/rlc"}
METRICS = ("lines", "branches", "functions", "regions")
CHUNK = 500


def layer_of(name, manifest_layer):
    layer = manifest_layer.split(":")[-1]
    if layer in SCOPES:
        return layer
    for key in SCOPES:
        if name.startswith(key):
            return key
    return None


def load_manifest(build_dir):
    path = build_dir / "harnesses" / "manifest.tsv"
    if not path.exists():
        sys.exit("ERROR: %s not found. Run BUILD_MODE=coverage ./scripts/build.sh first." % path)
    rows = {}
    for line in path.read_text().splitlines()[1:]:
        if line.strip():
            name, layer, binary = line.split("\t")
            rows[name] = {"layer": layer, "path": binary}
    info = {}
    bi = build_dir / "harnesses" / "build_info.txt"
    if bi.exists():
        info = dict(l.split("=", 1) for l in bi.read_text().splitlines() if "=" in l)
    if info.get("build_mode") != "coverage":
        sys.exit("ERROR: %s is not a coverage build (build_mode=%s)" % (build_dir, info.get("build_mode")))
    return rows, info


def replay(binary, files, profile_dir):
    """Runs every corpus file once; each process writes its own .profraw."""
    env = dict(os.environ, LLVM_PROFILE_FILE=str(profile_dir / "%p-%m.profraw"),
               ASAN_OPTIONS="detect_leaks=0:halt_on_error=0", UBSAN_OPTIONS="halt_on_error=0")
    failures = 0
    for i in range(0, len(files), CHUNK):
        chunk = [str(f) for f in files[i:i + CHUNK]]
        p = subprocess.run([binary, "-runs=1", "-timeout=10"] + chunk, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if p.returncode != 0:
            # A crashing input stops the chunk: replay the rest one by one.
            failures += 1
            for f in chunk:
                subprocess.run([binary, "-runs=1", "-timeout=10", f], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return failures


def summarize(binary, profdata, source_dir):
    cmd = [str(LLVM_BIN / "llvm-cov"), "export", "-summary-only", "-instr-profile=%s" % profdata,
           binary, str(source_dir)]
    data = json.loads(subprocess.run(cmd, check=True, stdout=subprocess.PIPE).stdout)["data"][0]
    totals = {m: {"covered": data["totals"][m]["covered"], "count": data["totals"][m]["count"],
                  "percent": round(data["totals"][m]["percent"], 2)} for m in METRICS}
    files = []
    for f in data["files"]:
        rel = os.path.relpath(f["filename"], source_dir.parent.parent)
        files.append({"file": rel, **{m: [f["summary"][m]["covered"], f["summary"][m]["count"]] for m in METRICS}})
    return totals, files


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cov-build-dir", default=str(ROOT / "build" / "coverage"))
    ap.add_argument("--run-dir", help="runner output dir; uses <run-dir>/<target>/corpus")
    ap.add_argument("--corpus-root", help="corpus for X under <dir>/X/ (or <dir>/<layer>/X/)")
    ap.add_argument("--targets", nargs="+", default=["all"])
    ap.add_argument("--target-map", help="JSON mapping run target names to coverage binary names")
    ap.add_argument("--out", default=None, help="output dir (default: run-dir, else out/coverage)")
    ap.add_argument("--html", action="store_true", help="also write llvm-cov HTML per target")
    args = ap.parse_args()
    if not args.run_dir and not args.corpus_root:
        ap.error("give --run-dir or --corpus-root")

    build_dir = Path(args.cov_build_dir).resolve()
    manifest, info = load_manifest(build_dir)
    ocudu = ROOT / "third_party" / "ocudu"
    if args.targets != ["all"]:
        names = args.targets
    elif args.run_dir:
        names = json.loads((Path(args.run_dir) / "run.json").read_text())["targets"]
    else:
        names = [n for n in manifest if n.endswith("_fuzzer")]
    target_map = json.loads(Path(args.target_map).read_text()) if args.target_map else None
    out = Path(args.out or args.run_dir or ROOT / "out" / "coverage").resolve()
    out.mkdir(parents=True, exist_ok=True)

    result = {"cov_build": info, "scope": SCOPES, "requested_targets": names, "targets": {}, "errors": {}}
    for name in names:
        binary_name = target_map.get(name) if target_map is not None else name
        if binary_name not in manifest:
            result["errors"][name] = "not in coverage build: %s" % binary_name
            continue
        layer = layer_of(binary_name, manifest[binary_name]["layer"])
        if layer is None:
            result["errors"][name] = "unknown layer"
            continue
        if args.run_dir:
            corpus = Path(args.run_dir) / name / "corpus"
        else:
            base = Path(args.corpus_root)
            corpus = next((c for c in (base / name, base / layer / name, base / layer) if c.is_dir()), base / name)
        files = sorted(p for p in corpus.glob("*") if p.is_file()) if corpus.is_dir() else []
        if not files:
            result["errors"][name] = "empty corpus: %s" % corpus
            continue
        with tempfile.TemporaryDirectory() as tmp:
            prof_dir = Path(tmp)
            failures = replay(manifest[binary_name]["path"], files, prof_dir)
            profdata = out / ("%s.profdata" % name)
            subprocess.run([str(LLVM_BIN / "llvm-profdata"), "merge", "-sparse", "-o", str(profdata)] +
                           [str(p) for p in prof_dir.glob("*.profraw")], check=True)
        source_dir = ocudu / SCOPES[layer]
        totals, per_file = summarize(manifest[binary_name]["path"], profdata, source_dir)
        result["targets"][name] = {"layer": layer, "binary": binary_name, "corpus": str(corpus), "inputs": len(files),
                                   "crashing_chunks": failures, **totals, "files": per_file}
        if args.html:
            html_dir = out / "coverage_html" / name
            subprocess.run([str(LLVM_BIN / "llvm-cov"), "show", "-format=html", "-show-branches=count",
                            "-instr-profile=%s" % profdata, "-output-dir=%s" % html_dir,
                            manifest[binary_name]["path"], str(source_dir)], check=True, stdout=subprocess.DEVNULL)
        t = result["targets"][name]
        print("%-28s inputs=%-6d line %5.1f%% (%d/%d)  branch %5.1f%% (%d/%d)  func %5.1f%% (%d/%d)" % (
            name, len(files), t["lines"]["percent"], t["lines"]["covered"], t["lines"]["count"],
            t["branches"]["percent"], t["branches"]["covered"], t["branches"]["count"],
            t["functions"]["percent"], t["functions"]["covered"], t["functions"]["count"]))
    if not names:
        result["errors"]["all"] = "no requested targets"
    result["status"] = "failed" if result["errors"] else "completed"
    (out / "coverage.json").write_text(json.dumps(result, indent=2, ensure_ascii=False))
    for name, error in result["errors"].items():
        print("ERROR: %s: %s" % (name, error), file=sys.stderr)
    print("coverage: %s" % (out / "coverage.json"))
    return 2 if result["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
