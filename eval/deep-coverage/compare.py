#!/usr/bin/env python3
"""Compare exact LCOV source lines from one completed LLVM 18 replay collection.

--report optionally verifies and uses an existing coverage-map/analyze.py report.
Otherwise the same analyzer reads the full exports directly. No binary is run.
"""

import argparse
import csv
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "r3_map_analyzer", Path(__file__).resolve().parent.parent / "coverage-map/analyze.py")
analyzer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(analyzer)
InputError = analyzer.InputError
METRICS = ("lines", "branches", "functions", "instantiations")
UNVERIFIED = object()


def require(condition, message):
    if not condition:
        raise InputError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def local_file(root, name):
    require(isinstance(name, str) and name and not Path(name).is_absolute(), "expected relative artifact path")
    path = (root / name).resolve()
    require(root in path.parents and path.is_file(), f"missing or escaped artifact: {name}")
    return path


def source_file(name):
    require(isinstance(name, str) and name == analyzer.normalize_path(name, "plan file")
            and any(name.startswith(scope + "/") for scope in analyzer.SCOPES),
            f"expected canonical lib/mac or lib/rlc relative file: {name}")
    return name


def read_lcov(path, root):
    """Sum duplicate DA records by (normalized file, line); coverage is count > 0."""
    files, active, selected = {}, False, None
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.startswith("SF:"):
            require(not active, "LCOV record missing end_of_record")
            active = True
            selected = next((rel for scope in analyzer.SCOPES
                             if (rel := analyzer.relative_file(raw[3:], root, scope)) is not None), None)
            if selected is not None:
                files.setdefault(selected, {})
        elif raw.startswith("DA:"):
            require(active, "LCOV DA outside source record")
            fields = raw[3:].split(",")
            require(len(fields) in (2, 3) and fields[0].isdigit() and fields[1].isdigit(), "invalid LCOV DA")
            line, count = int(fields[0]), int(fields[1])
            require(line > 0, "LCOV source line must be positive")
            if selected is not None:
                files[selected][line] = files[selected].get(line, 0) + count
        elif raw == "end_of_record":
            require(active, "LCOV end outside source record")
            active, selected = False, None
    require(not active, "LCOV truncated final record")
    require(files, "LCOV has no files under recorded OCUDU scope")
    return files


def load_evidence(replay_dir, report_path=None):
    root = Path(replay_dir).resolve()
    hashes = {}

    def checked(name, expected=UNVERIFIED):
        path = local_file(root, name)
        hashes[name] = digest(path)
        require(expected is UNVERIFIED or hashes[name] == expected, f"artifact hash mismatch: {name}")
        return path

    provenance, _ = analyzer.read_json(checked("provenance.json"))
    provenance = analyzer.obj(provenance, "provenance")
    require(provenance.get("schema") == "r3-deep-coverage-collection/v1"
            and provenance.get("status") == "completed", "completed deep collection required")
    checks = analyzer.obj(provenance.get("frozen_input_checks", {}), "frozen_input_checks")
    require(all(checks.get(key) is True for key in ("sources_unchanged", "build_metadata_unchanged",
            "binaries_unchanged", "corpora_unchanged", "plan_unchanged")), "frozen-input checks incomplete")
    versions = analyzer.obj(provenance.get("tool_versions", {}), "tool_versions")
    require(all(re.search(r"LLVM version 18\.", versions.get(tool, ""))
                for tool in ("llvm-cov", "llvm-profdata")), "LLVM 18 collection required")
    manifest, _ = analyzer.read_json(checked("manifest.json", provenance["manifest_sha256"]))
    manifest = analyzer.obj(manifest, "manifest")
    checked("source-hashes.json", provenance["source_hashes_sha256"])
    source_root = analyzer.source_root(manifest.get("source_root"))
    require(source_root == analyzer.source_root(provenance.get("source_root")), "source_root mismatch")
    replays = {row["label"]: row for row in provenance["replays"]}
    require(len(replays) == len(provenance["replays"]), "duplicate replay label")
    evidence, file_rows, expected_inputs = {}, [], {}
    for entry in analyzer.items(manifest.get("exports"), "exports", nonempty=True):
        label, scope = entry["label"], entry["scope"]
        require(label not in evidence and label in replays, "duplicate or unknown manifest label")
        require(analyzer.source_root(entry.get("source_root", source_root)) == source_root,
                "mixed manifest source roots")
        replay = replays[label]
        require(scope == replay["scope"], "replay scope mismatch")
        export_path = checked(entry["path"], replay["export_sha256"])
        export, export_hash = analyzer.read_json(export_path)
        result = analyzer.analyze_export(export, label, scope, source_root)
        lcov_path = checked(replay["lcov_path"], replay["lcov_sha256"])
        evidence[label] = {"lines": read_lcov(lcov_path, source_root), "binary": replay["binary"]}
        file_rows.extend(result["files"])
        expected_inputs[label] = (scope, export_hash)
    require(set(replays) == set(evidence), "manifest/replay label mismatch")
    if report_path is not None:
        report, hashes["analyzer_report"] = analyzer.read_json(Path(report_path))
        report = analyzer.obj(report, "analyzer report")
        require(report.get("schema") == "r3-coverage-map/v1", "wrong analyzer report schema")
        seen = set()
        for item in report["inputs"]:
            label = item["label"]
            require(label not in seen and expected_inputs.get(label) == (item["scope"], item["sha256"])
                    and analyzer.source_root(item["source_root"]) == source_root, "report input mismatch")
            seen.add(label)
        require(seen == set(evidence), "report label mismatch")
        order = lambda row: (row["label"], row["data_index"], row["file"])
        require(sorted(report["files"], key=order) == sorted(file_rows, key=order), "stale report file summaries")
        file_rows = report["files"]
    for value in evidence.values():
        value["summaries"] = {}
    for row in file_rows:
        summaries = evidence[row["label"]]["summaries"]
        require(row["file"] not in summaries, "multiple LLVM data items for one file are ambiguous")
        summaries[row["file"]] = {metric: {key: row[f"{metric}_{key}"] for key in ("covered", "count", "percent")}
                                  for metric in METRICS}
    for label, value in evidence.items():
        require(set(value["lines"]) == set(value["summaries"]), f"LCOV/LLVM file set mismatch: {label}")
    return evidence, provenance, source_root, hashes


def side(evidence, label, filename):
    counts = evidence[label]["lines"].get(filename)
    if counts is None:
        return {"status": "absent", "instrumented": None, "covered": None,
                "percent": None, "llvm_summary": None}, set(), set()
    lines, covered = set(counts), {line for line, count in counts.items() if count > 0}
    return {"status": "instrumented" if lines else "present_no_lines", "instrumented": len(lines),
            "covered": len(covered), "percent": 100 * len(covered) / len(lines) if lines else None,
            "llvm_summary": evidence[label]["summaries"][filename]}, lines, covered


def compare_file(evidence, before, after, filename):
    b, bl, bc = side(evidence, before, filename)
    a, al, ac = side(evidence, after, filename)
    comparable = b["status"] != "absent" and a["status"] != "absent"
    common = bl & al
    return {"file": filename, "before_label": before, "after_label": after, "before": b, "after": a,
            "status": "comparable" if comparable else "not_instrumented_in_both",
            "common_instrumented": len(common) if comparable else None,
            "common_before_covered": len(bc & common) if comparable else None,
            "common_after_covered": len(ac & common) if comparable else None,
            "new_covered": len((ac - bc) & common) if comparable else None,
            "lost_covered": len((bc - ac) & common) if comparable else None,
            "new_covered_lines": sorted((ac - bc) & common) if comparable else None,
            "lost_covered_lines": sorted((bc - ac) & common) if comparable else None,
            "before_only_instrumented_lines": sorted(bl - al),
            "after_only_instrumented_lines": sorted(al - bl),
            "additional_covered": len(ac - bc) if comparable else None,
            "additional_covered_lines": sorted(ac - bc) if comparable else None}


def build_comparisons(plan, evidence, provenance):
    plan = analyzer.obj(plan, "plan")
    require(plan.get("schema") == "r3-deep-comparison/v1", "expected r3-deep-comparison/v1")
    outputs, labels = {"comparisons": [], "entities": []}, set()
    cases = {row["label"]: row for row in provenance["cases"]}
    for kind in outputs:
        for spec in analyzer.items(plan.get(kind, []), kind):
            spec = analyzer.obj(spec, "comparison entry")
            label = analyzer.string(spec.get("label"), "comparison label")
            require(label not in labels, "duplicate comparison label")
            labels.add(label)
            analyzer.string(spec.get("description"), "description")
            b, a = (spec["before"], spec["after"]) if kind == "comparisons" else (spec["control"], spec["case"])
            require(b in evidence and a in evidence, f"unknown case in {label}")
            names = spec["files"] if kind == "comparisons" else [spec["file"]]
            names = [source_file(name) for name in analyzer.items(names, "files", nonempty=True)]
            require(len(names) == len(set(names)), "duplicate comparison file")
            if kind == "entities":
                require(evidence[b]["binary"] == evidence[a]["binary"], "control/case must use same binary")
                inputs = cases[b]["inputs"]
                require(inputs and all(item["size"] == 0 and item["sha256"] == hashlib.sha256(b"").hexdigest()
                                       for item in inputs), "entity control must contain only zero-byte inputs")
            for name in names:
                outputs[kind].append({"label": label, "description": spec["description"],
                                      **compare_file(evidence, b, a, name)})
    require(labels, "empty comparison plan")
    return outputs


def write_csv(path, rows):
    flat = []
    for row in rows:
        result = {key: ";".join(map(str, value)) if isinstance(value, list) else value
                  for key, value in row.items() if key not in ("before", "after")}
        for prefix in ("before", "after"):
            for key, value in row[prefix].items():
                if key != "llvm_summary":
                    result[f"{prefix}_{key}"] = value
            for metric in METRICS:
                for key in ("covered", "count", "percent"):
                    summary = row[prefix]["llvm_summary"]
                    result[f"{prefix}_llvm_{metric}_{key}"] = summary[metric][key] if summary else None
        flat.append(result)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(flat[0]) if flat else ["label", "file", "status"])
        writer.writeheader()
        writer.writerows(flat)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("replay-dir", "plan", "out"):
        parser.add_argument("--" + flag, required=True)
    parser.add_argument("--report", help="optional existing analyze.py report.json")
    args = parser.parse_args(argv)
    try:
        out = Path(args.out).resolve()
        require(not out.exists() and not Path(args.out).is_symlink(), "output must be a fresh directory")
        plan, plan_hash = analyzer.read_json(Path(args.plan))
        evidence, provenance, root, hashes = load_evidence(args.replay_dir, args.report)
        outputs = build_comparisons(plan, evidence, provenance)
        hashes.update({"comparison_plan": plan_hash, "comparison_tool": digest(Path(__file__)),
                       "analyzer_tool": digest(Path(analyzer.__file__))})
        report = {"schema": "r3-deep-comparison-results/v1", "source_root": root,
                  "input_sha256": hashes, "project_commit": provenance.get("project_commit"),
                  "ocudu_commit": provenance.get("ocudu_commit"), "tool_versions": provenance["tool_versions"],
                  "definitions": {"common": "Intersection of instrumented DA lines, separately for each exact file.",
                    "additional": "Case covered lines minus empty-control covered lines; includes instrumentation-only lines separately reported.",
                    "absent": "File absent from linked instrumentation; coverage is null, not zero percent.",
                    "llvm_summary": "Original per-file LLVM denominators; never substituted with common-line denominator."},
                  **outputs}
        out.mkdir(parents=True, exist_ok=False)
        for kind in outputs:
            write_csv(out / (kind + ".csv"), outputs[kind])
        (out / "comparison.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"compared {sum(map(len, outputs.values()))} exact-file pairs: {out}")
        return 0
    except (InputError, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
