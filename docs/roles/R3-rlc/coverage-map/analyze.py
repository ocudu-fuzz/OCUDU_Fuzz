#!/usr/bin/env python3
"""Analyze full LLVM 18 coverage exports without executing target binaries.

Single export:
  python3 analyze.py --export export.json --label um6 --scope lib/rlc \
    --source-root /workspace/third_party/ocudu --output out/new-map

Manifest (paths relative to the manifest, source_root is the recorded build path):
  {"source_root": "/workspace/third_party/ocudu", "exports": [
    {"label": "um6", "path": "exports/um6.json", "scope": "lib/rlc"}]}

Each function row is an LLVM instrumentation record, not a deduplicated C++
source function. LLVM file summaries for functions and instantiations are kept
separately. No records, template specializations, files, or exports are merged.
Only functions whose definition/main-view file is in scope enter the function
table. Macro/header references alone do not make an out-of-scope function ours.
Zero count means unexecuted in this profile, not absent from the binary/source.
"""

import argparse
import csv
import hashlib
import json
import math
import posixpath
import subprocess
import sys
from collections import Counter
from pathlib import Path


SCOPES = ("lib/mac", "lib/rlc")
METRICS = ("lines", "branches", "functions", "instantiations", "regions")
FILE_COLUMNS = ["label", "data_index", "scope", "file", "recorded_filename"] + [
    f"{metric}_{field}" for metric in METRICS for field in ("covered", "count", "percent")
]
FUNCTION_COLUMNS = [
    "label", "data_index", "record_index", "record_id", "scope", "file",
    "mangled_name", "demangled_name", "execution_count", "executed", "start_line",
    "start_column", "end_line", "end_column", "primary_file_id",
    "code_regions", "executed_code_regions", "same_name_location_records",
]
DEFINITIONS = {
    "function_row": "One data[].functions[] record, with original mangled name and execution count; no deduplication.",
    "unexecuted": "A selected instrumentation record with exported execution count == 0; not proof of unreachable code.",
    "primary_file": "LLVM 18 main-view rule: first filename ID not targeted by an ExpansionRegion (kind 1).",
    "location": "Bounding source coordinates of CodeRegion (kind 0) entries in the primary file; all regions also retained.",
    "duplicate_diagnostic": "same_name_location_records counts records sharing mangled name, normalized primary file and bounding coordinates within one export data item; records are never merged or counts summed.",
    "templates": "Different mangled specializations and repeated emitted records stay separate. LLVM file summary functions may group instantiations; its instantiations metric is also preserved.",
    "summary_denominator": "Per-file LLVM summaries describe instrumented code linked into this export's binary, not all OCUDU source code. No cross-binary union or count sum is claimed.",
    "scope": "Paths are lexically normalized under the explicitly supplied recorded OCUDU source root and exact lib/mac or lib/rlc subtree. No suffix-only matching.",
    "external_macro": "File summaries may include expansions whose defining function is outside scope; they remain file coverage, not in-scope function definitions.",
    "provenance": "Raw export SHA-256 is recorded. This analyzer cannot verify compiler, binary, profile, corpus, source commit or execution conditions; preserve their separate manifests.",
}


class InputError(ValueError):
    """Invalid or ambiguous coverage evidence."""


def obj(value, where):
    if not isinstance(value, dict):
        raise InputError(f"{where}: expected object")
    return value


def items(value, where, nonempty=False):
    if not isinstance(value, list) or (nonempty and not value):
        raise InputError(f"{where}: expected {'nonempty ' if nonempty else ''}array")
    return value


def integer(value, where):
    if type(value) is not int or value < 0:
        raise InputError(f"{where}: expected nonnegative integer")
    return value


def string(value, where):
    if not isinstance(value, str) or not value or any(c in value for c in "\r\n\x00"):
        raise InputError(f"{where}: expected nonempty single-line string")
    return value


def normalize_path(value, where):
    value = string(value, where)
    if "\\" in value:
        raise InputError(f"{where}: expected Linux/POSIX source path")
    return posixpath.normpath(value)


def source_root(value):
    root = normalize_path(value, "source_root")
    if not root.startswith("/") or root == "/":
        raise InputError("source_root: expected absolute recorded OCUDU source directory, not /")
    return root.rstrip("/")


def relative_file(filename, root, scope):
    normalized = normalize_path(filename, "filename")
    prefix = root + "/" + scope + "/"
    if normalized.startswith(prefix):
        return normalized[len(root) + 1:]
    return None


def metric(value, where):
    value = obj(value, where)
    count = integer(value.get("count"), where + ".count")
    covered = integer(value.get("covered"), where + ".covered")
    percent = value.get("percent")
    if covered > count:
        raise InputError(f"{where}: covered exceeds count")
    if type(percent) not in (int, float) or not math.isfinite(percent) or not 0 <= percent <= 100:
        raise InputError(f"{where}.percent: expected finite number from 0 to 100")
    return {"count": count, "covered": covered, "percent": percent}


def regions_for_function(function, where):
    filenames = [normalize_path(p, where + ".filenames") for p in
                 items(function.get("filenames"), where + ".filenames", nonempty=True)]
    regions = items(function.get("regions"), where + ".regions", nonempty=True)
    expanded = set()
    for i, region in enumerate(regions):
        if not isinstance(region, list) or len(region) != 8:
            raise InputError(f"{where}.regions[{i}]: expected LLVM 18 eight-element region")
        for value in region:
            integer(value, f"{where}.regions[{i}]")
        if region[5] >= len(filenames) or region[6] >= len(filenames):
            raise InputError(f"{where}.regions[{i}]: filename ID out of range")
        if (region[2], region[3]) < (region[0], region[1]):
            raise InputError(f"{where}.regions[{i}]: reversed source coordinates")
        if region[7] == 1:
            expanded.add(region[6])
    main = next((i for i in range(len(filenames)) if i not in expanded), None)
    if main is None:
        raise InputError(f"{where}: no non-expanded primary file")
    return filenames, regions, main


def analyze_export(document, label, scope, root):
    """Return selected files/records and separately named LLVM summary counts."""
    string(label, "label")
    if scope not in SCOPES:
        raise InputError(f"scope: expected one of {SCOPES}")
    root = source_root(root)
    document = obj(document, "export")
    if document.get("type") != "llvm.coverage.json.export" or document.get("version") != "2.0.1":
        raise InputError("expected LLVM 18 full export type llvm.coverage.json.export version 2.0.1")
    data = items(document.get("data"), "data", nonempty=True)
    file_rows, function_rows, datasets = [], [], []
    for data_index, block in enumerate(data):
        where = f"data[{data_index}]"
        block = obj(block, where)
        files = items(block.get("files"), where + ".files", nonempty=True)
        functions = items(block.get("functions"), where + ".functions", nonempty=True)
        selected_files = []
        seen_files = set()
        for i, raw in enumerate(files):
            raw = obj(raw, f"{where}.files[{i}]")
            filename = string(raw.get("filename"), f"{where}.files[{i}].filename")
            rel = relative_file(filename, root, scope)
            if rel is None:
                continue
            if rel in seen_files:
                raise InputError(f"{where}: duplicate normalized file summary {rel}")
            seen_files.add(rel)
            # Summary-only exports cannot supply a function map or source mapping.
            items(raw.get("segments"), f"{where}.files[{i}].segments")
            summary = obj(raw.get("summary"), f"{where}.files[{i}].summary")
            row = {"label": label, "data_index": data_index, "scope": scope,
                   "file": rel, "recorded_filename": filename}
            for name in METRICS:
                summary_metric = metric(summary.get(name), f"{where}.files[{i}].summary.{name}")
                row.update({name + "_" + k: v for k, v in summary_metric.items()})
            selected_files.append(row)
        if not selected_files:
            raise InputError(f"{where}: no file summaries under {root}/{scope}/; check recorded source root")
        selected_functions = []
        for index, function in enumerate(functions):
            fw = f"{where}.functions[{index}]"
            function = obj(function, fw)
            name = string(function.get("name"), fw + ".name")
            count = integer(function.get("count"), fw + ".count")
            filenames, regions, main = regions_for_function(function, fw)
            rel = relative_file(filenames[main], root, scope)
            if rel is None:
                continue
            if rel not in seen_files:
                raise InputError(f"{fw}: primary file {rel} has no file summary; export complete scope")
            code = [r for r in regions if r[5] == main and r[7] == 0]
            if not code:
                raise InputError(f"{fw}: no code region in primary file")
            start = min((r[0], r[1]) for r in code)
            end = max((r[2], r[3]) for r in code)
            row = {"label": label, "data_index": data_index, "record_index": index,
                   "record_id": f"{label}:{data_index}:{index}", "scope": scope, "file": rel,
                   "mangled_name": name, "demangled_name": None, "execution_count": count,
                   "executed": count > 0, "start_line": start[0], "start_column": start[1],
                   "end_line": end[0], "end_column": end[1], "primary_file_id": main,
                   "code_regions": len(code), "executed_code_regions": sum(r[4] > 0 for r in code),
                   "recorded_filenames": function["filenames"], "regions": [
                       {"start_line": r[0], "start_column": r[1], "end_line": r[2], "end_column": r[3],
                        "execution_count": r[4], "file_id": r[5], "expanded_file_id": r[6],
                        "kind": r[7], "recorded_filename": function["filenames"][r[5]],
                        "scoped_file": relative_file(filenames[r[5]], root, scope)} for r in regions]}
            selected_functions.append(row)
        if not selected_functions:
            raise InputError(f"{where}: no function definitions in selected scope; full export required")
        def identity(row):
            return tuple(row[key] for key in ("mangled_name", "file", "start_line", "start_column", "end_line", "end_column"))
        repeated = Counter(identity(row) for row in selected_functions)
        for row in selected_functions:
            row["same_name_location_records"] = repeated[identity(row)]
        summaries = {name: {"covered": sum(row[name + "_covered"] for row in selected_files),
                            "count": sum(row[name + "_count"] for row in selected_files)} for name in METRICS}
        datasets.append({
            "label": label, "data_index": data_index, "scope": scope, "source_root": root,
            "file_count": len(selected_files), "llvm_file_summary_sums": summaries,
            "function_record_count": len(selected_functions),
            "executed_function_record_count": sum(row["executed"] for row in selected_functions),
            "unexecuted_function_record_count": sum(not row["executed"] for row in selected_functions),
            "same_name_location_group_count": len(repeated),
            "duplicate_record_groups": sum(n > 1 for n in repeated.values()),
            "record_count_minus_llvm_function_count": len(selected_functions) - summaries["functions"]["count"],
            "record_count_minus_llvm_instantiation_count": len(selected_functions) - summaries["instantiations"]["count"],
        })
        file_rows.extend(sorted(selected_files, key=lambda row: row["file"]))
        function_rows.extend(selected_functions)
    return {"datasets": datasets, "files": file_rows, "functions": function_rows}


def read_json(path):
    def reject_constant(value):
        raise ValueError(f"non-JSON numeric constant: {value}")

    try:
        payload = path.read_bytes()
        document = json.loads(payload, parse_constant=reject_constant)
    except (OSError, ValueError) as exc:
        raise InputError(f"{path}: cannot read valid JSON: {exc}") from exc
    return document, hashlib.sha256(payload).hexdigest()


def read_inputs(args):
    if args.manifest:
        path = Path(args.manifest).resolve()
        manifest, digest = read_json(path)
        manifest = obj(manifest, "manifest")
        entries = items(manifest.get("exports"), "manifest.exports", nonempty=True)
        root = args.source_root or manifest.get("source_root")
        specs = []
        for index, entry in enumerate(entries):
            entry = obj(entry, f"manifest.exports[{index}]")
            filename = string(entry.get("path"), f"manifest.exports[{index}].path")
            specs.append({"path": (path.parent / filename).resolve(), "label": entry.get("label"),
                          "scope": entry.get("scope"), "source_root": entry.get("source_root", root)})
        provenance = {"manifest": str(path), "manifest_sha256": digest}
    else:
        specs = [{"path": Path(args.export).resolve(), "label": args.label,
                  "scope": args.scope, "source_root": args.source_root}]
        provenance = {}
    labels = [string(spec["label"], "label") for spec in specs]
    if len(set(labels)) != len(labels):
        raise InputError("labels must be unique; exports are separate measurements")
    return specs, provenance


def demangle(rows, executable):
    names = sorted({row["mangled_name"] for row in rows})
    try:
        completed = subprocess.run([executable], input="\n".join(names) + "\n", text=True,
                                   capture_output=True, check=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        raise InputError(f"demangler failed: {exc}") from exc
    outputs = completed.stdout.splitlines()
    if len(outputs) != len(names):
        raise InputError("demangler returned a different number of names")
    mapped = dict(zip(names, outputs))
    for row in rows:
        row["demangled_name"] = mapped[row["mangled_name"]]


def write_csv(path, columns, rows):
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--export", help="one complete llvm-cov export JSON")
    inputs.add_argument("--manifest", help="JSON manifest listing separate exports")
    parser.add_argument("--label", help="measurement label for --export")
    parser.add_argument("--scope", choices=SCOPES, help="expected source subtree for --export")
    parser.add_argument("--source-root", help="absolute OCUDU source root recorded in the export")
    parser.add_argument("--demangler", help="optional llvm-cxxfilt/c++filt executable (no shell command)")
    parser.add_argument("--output", required=True, help="new output directory, must not already exist")
    args = parser.parse_args(argv)
    if args.manifest and (args.label or args.scope):
        parser.error("--label and --scope belong in manifest entries")
    try:
        output = Path(args.output).resolve()
        if output.exists():
            raise InputError(f"output already exists: {output}")
        specs, provenance = read_inputs(args)
        report = {"schema": "r3-coverage-map/v1", "definitions": DEFINITIONS,
                  "provenance": provenance, "inputs": [], "datasets": [], "files": [], "functions": []}
        for spec in specs:
            document, digest = read_json(spec["path"])
            result = analyze_export(document, spec["label"], spec["scope"], spec["source_root"])
            report["inputs"].append({**spec, "path": str(spec["path"]), "sha256": digest})
            for key in ("datasets", "files", "functions"):
                report[key].extend(result[key])
        if args.demangler:
            demangle(report["functions"], args.demangler)
        report["provenance"]["demangler"] = args.demangler
        unexecuted = [row for row in report["functions"] if not row["executed"]]
        # Validate every input before creating any output; never replace old evidence.
        output.mkdir(parents=True, exist_ok=False)
        (output / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        (output / "unexecuted-functions.json").write_text(json.dumps({
            "schema": "r3-unexecuted-function-records/v1", "definition": DEFINITIONS["unexecuted"],
            "inputs": report["inputs"], "record_count": len(unexecuted), "functions": unexecuted,
        }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        write_csv(output / "files.csv", FILE_COLUMNS, report["files"])
        write_csv(output / "functions.csv", FUNCTION_COLUMNS, report["functions"])
        write_csv(output / "unexecuted-functions.csv", FUNCTION_COLUMNS, unexecuted)
        print(f"coverage map: {output} ({len(report['datasets'])} data items, {len(unexecuted)} unexecuted records)")
        return 0
    except (InputError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
