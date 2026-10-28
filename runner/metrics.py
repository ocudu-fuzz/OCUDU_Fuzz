#!/usr/bin/env python3
"""Metrics collector (owner: R1) for R4's metrics definitions (eval/metrics-definitions.md).

Reads runner output (results.jsonl, summary.json, coverage.json) and computes, per target and run:

  metric            definition used here                                              source
  valid_ratio       accepted / inputs reported by the harness (contract H10)          results.jsonl "valid"
  fallback_ratio    sum(fallback) / sum(mutate calls) of the field-aware mutator       results.jsonl "mutation"
                    (contract v1.2 H11, D21; empty for baseline / non-reporting binaries)
  exec_per_sec      cases / wall-clock seconds incl. restarts ("mutation·실행·판정 전체") results.jsonl
  line/branch/func  llvm-cov %, MAC/RLC sources only                                  coverage.json
  unique_crash      distinct stack_hash among findings (all / known / new)            results.jsonl
  first_crash_s     seconds until the first finding (and first NEW finding)           results.jsonl "elapsed_s"
  libfuzzer_cov     libFuzzer edge counter (whole binary, for reference only)         summary.json
  seed              libFuzzer -seed of the run's first segment (rep seed)             results.jsonl / experiment.json
  seed_corpus_sha256 hash of the frozen initial seed corpus                           experiment.json / first record

Records with "timing_valid": false (process killed after a cut-off sanitizer report, contract §3.1) still count as
findings, but their time is unknown: first_crash_s / first_new_crash_s from such a record and the run's exec_per_sec
are left empty (None) and "timing_invalid" says why.

For an experiment (runner/experiment.py output) it also aggregates repetitions (mean, sample stdev, n) and the
baseline delta = <arm> mean - baseline mean for every other arm (R4 "Baseline delta").
Unique crashes are counted by stack_hash before minimization; minimization is the M3 step.

Usage
  python3 runner/metrics.py out/experiments/<name>-<stamp>     # experiment dir (experiment.json)
  python3 runner/metrics.py out/runs/<run_id>                  # one runner run
Writes metrics.json, metrics.csv and metrics.md next to the input.
"""

import csv
import json
import statistics
import sys
from pathlib import Path

COLUMNS = ["valid_ratio", "fallback_ratio", "exec_per_sec", "line_pct", "branch_pct", "func_pct", "unique_crash", "unique_crash_new",
           "unique_crash_known", "first_crash_s", "first_new_crash_s", "cases", "libfuzzer_cov"]
DELTA_COLUMNS = ["valid_ratio", "line_pct", "branch_pct", "func_pct", "unique_crash", "unique_crash_new"]
FINDING_CLASSES = {"sanitizer", "abort", "leak", "timeout", "oom", "deadly_signal", "target_exited", "libfuzzer"}


def run_metrics(run_dir):
    """Per-target metrics of one runner run directory."""
    run_dir = Path(run_dir)
    records = {}
    for line in (run_dir / "results.jsonl").read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            records.setdefault(r["target"], []).append(r)
    summary = {s["target"]: s for s in json.loads((run_dir / "summary.json").read_text())}
    cov_path = run_dir / "coverage.json"
    coverage = json.loads(cov_path.read_text())["targets"] if cov_path.exists() else {}

    out = {}
    for target, recs in records.items():
        recs.sort(key=lambda r: r["segment"])
        findings = [r for r in recs if r["class"] in FINDING_CLASSES]
        hashes = {r["stack_hash"] or r["kind"] for r in findings}
        new = {r["stack_hash"] or r["kind"] for r in findings if not r["known"]}
        known = {r["stack_hash"] or r["kind"] for r in findings if r["known"]}
        vin = sum(r["valid"]["inputs"] for r in recs if r.get("valid"))
        vacc = sum(r["valid"]["accepted"] for r in recs if r.get("valid"))
        mcalls = sum(r["mutation"]["calls"] for r in recs if r.get("mutation"))
        mfall = sum(r["mutation"]["fallback"] for r in recs if r.get("mutation"))
        cases = recs[-1].get("cases_total") or sum(r["stats"].get("execs", 0) for r in recs)
        wall = recs[-1].get("elapsed_s") or sum(r["duration_s"] for r in recs)
        timed = lambda r: r is not None and r.get("timing_valid", True)  # noqa: E731
        cut = sum(not timed(r) for r in recs)
        # Exit 124 = killed at deadline+grace after the process stalled at the crash: the campaign stops there
        # (truncated). -9/137 = killed earlier, the runner restarts: only the time metrics are unknown.
        truncated = any(not timed(r) and r.get("exit_code") == 124 for r in recs)
        if cut and truncated:
            timing_invalid = ("%d segment(s) killed after a cut-off report (report_despite_kill); stalled until "
                              "deadline+grace, campaign truncated: finding time and exec/s unknown" % cut)
        elif cut:
            timing_invalid = ("%d segment(s) killed (-9/137) after a cut-off report (report_despite_kill); the "
                              "run restarted: finding time and exec/s unknown" % cut)
        else:
            timing_invalid = None
        first_rec = findings[0] if findings else None
        first_new_rec = next((r for r in findings if not r["known"]), None)
        first = first_rec["elapsed_s"] if timed(first_rec) else None
        first_new = first_new_rec["elapsed_s"] if timed(first_new_rec) else None
        cov = coverage.get(target, {})
        out[target] = {
            # libFuzzer -seed of segment 0 (the rep seed); later segments use seed + segment (runner/README.md)
            "seed": recs[0].get("seed"),
            "seed_corpus_sha256": recs[0].get("seed_corpus_sha256"),   # single runs; experiments use experiment.json
            "valid_ratio": round(vacc / vin, 4) if vin else None,
            # field-aware mutator only (contract v1.2 H11, D21): fallback mutate() calls / all mutate() calls. None for the
            # baseline arm and for binaries that do not report (never 0 as a stand-in).
            "fallback_ratio": round(mfall / mcalls, 4) if mcalls else None,
            "mutate_calls": mcalls or None,
            "exec_per_sec": int(cases / wall) if wall and not cut else None,
            "line_pct": cov.get("lines", {}).get("percent"),
            "branch_pct": cov.get("branches", {}).get("percent"),
            "func_pct": cov.get("functions", {}).get("percent"),
            "unique_crash": len(hashes),
            "unique_crash_new": len(new),
            "unique_crash_known": len(known),
            "crash_events": len(findings),
            "first_crash_s": first,
            "first_new_crash_s": first_new,
            "cases": cases,
            "wall_s": round(wall, 2),
            "libfuzzer_cov": summary.get(target, {}).get("cov"),
            "timing_invalid": timing_invalid,
            "truncated": truncated,
            "crash_found": bool(findings),
            "new_crash_found": any(not r["known"] for r in findings),
            "new_findings": sorted({(r["stack_hash"], r["kind"], r["frames"][0] if r["frames"] else "")
                                    for r in findings if not r["known"]},
                                   key=lambda finding: tuple(value or "" for value in finding)),
        }
    return out


def agg(values):
    vals = [v for v in values if v is not None]
    if not vals:
        return {"mean": None, "stdev": None, "n": 0}
    return {"mean": round(statistics.mean(vals), 4),
            "stdev": round(statistics.stdev(vals), 4) if len(vals) > 1 else 0.0, "n": len(vals)}


def median_of(values):
    vals = [v for v in values if v is not None]
    return round(statistics.median(vals), 4) if vals else None


def fmt(a, digits=2):
    if a["mean"] is None:
        return "–"
    if a["n"] > 1:
        return "%.*f ± %.*f" % (digits, a["mean"], digits, a["stdev"])
    return "%.*f" % (digits, a["mean"])


def experiment_metrics(exp_dir):
    exp = json.loads((exp_dir / "experiment.json").read_text())
    rows, per = [], {}
    for run in exp["runs"]:
        logical = {v: k for k, v in run["targets"].items()}
        m = run_metrics(run["run_dir"])
        for target, vals in m.items():
            row = {"arm": run["arm"], "rep": run["rep"], "target": logical.get(target, target), "binary": target}
            row.update(vals)
            row["seed"] = run.get("seed", vals.get("seed"))   # experiment.json's rep seed; records in older fixtures lack it
            corpus = exp.get("seed_corpora", {}).get(row["target"], {})
            row["seed_corpus_sha256"] = corpus.get("sha256", vals.get("seed_corpus_sha256"))
            rows.append(row)
            per.setdefault((run["arm"], row["target"]), []).append(row)
    aggregated, observations = {}, {}
    for (arm, target), rs in per.items():
        aggregated.setdefault(arm, {})[target] = {c: agg([r[c] for r in rs]) for c in COLUMNS}
        total = len(rs)
        found = sum(r["crash_found"] for r in rs)
        new_found = sum(r["new_crash_found"] for r in rs)
        observations.setdefault(arm, {})[target] = {
            "runs": total,
            "first_crash": {"found": found, "not_found": total - found},
            "first_new_crash": {"found": new_found, "not_found": total - new_found},
            # R4 report format (eval/metrics-definitions.md): "found k/n" + median of the runs that found one, no mean/sd.
            # first_new_crash_s (known excluded) is the main value, first_crash_s (known included) is for reference.
            "first_new_crash_median_s": median_of([r["first_new_crash_s"] for r in rs]),
            "first_crash_median_s": median_of([r["first_crash_s"] for r in rs]),
            # runs that found one AND have a time value: the median is over these (m <= k). They differ when a finding's
            # time is unknown (e.g. a run whose time metrics were invalidated, contract v1.2 §3.1, D20).
            "first_new_crash_timed": sum(r["first_new_crash_s"] is not None for r in rs),
            "first_crash_timed": sum(r["first_crash_s"] is not None for r in rs),
            "wall_s": agg([r["wall_s"] for r in rs]),
        }
    truncated = sorted({(r["arm"], r["target"]) for r in rows if r.get("truncated")})
    delta = {}
    base = aggregated.get("baseline", {})
    for arm, targets in aggregated.items():
        if arm == "baseline":
            continue
        for target, vals in targets.items():
            if target in base:
                delta.setdefault(arm, {})[target] = {
                    c: (round(vals[c]["mean"] - base[target][c]["mean"], 4)
                        if vals[c]["mean"] is not None and base[target][c]["mean"] is not None else None)
                    for c in DELTA_COLUMNS}
                delta[arm][target]["truncated"] = (arm, target) in truncated or ("baseline", target) in truncated
    return {"experiment": exp["name"], "reps": exp["reps"], "rows": rows,
            "aggregated": aggregated, "observations": observations, "delta": delta,
            "truncated": [{"arm": arm, "target": target} for arm, target in truncated],
            # settings that limit what the numbers mean (from experiment.json; absent in older experiments)
            "allow_empty_seeds": exp.get("allow_empty_seeds", False),
            "empty_seed_targets": exp.get("empty_seed_targets", []),
            "engine_default_differs": exp.get("engine_default_differs", []),
            "effective": exp.get("effective")}


def write_outputs(target_dir, result, rows):
    (target_dir / "metrics.json").write_text(json.dumps(result, indent=2, ensure_ascii=False))
    keys = ["arm", "rep", "seed", "target", "binary", "seed_corpus_sha256"] + COLUMNS + [
        "crash_events", "wall_s", "crash_found", "new_crash_found", "mutate_calls", "timing_invalid"]
    with open(target_dir / "metrics.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)


TRUNC = " ⚠절단"  # marks (arm, target) cells that include a campaign truncated by a kill (contract §3.1)


def markdown_experiment(result):
    cut_cells = {(t["arm"], t["target"]) for t in result.get("truncated", [])}
    lines = ["# %s — %d회 반복 (valid·exec/s·coverage 등은 평균 ± 표준편차, 첫 crash 는 발견 k/n · 중앙값)" %
             (result["experiment"], result["reps"]), "",
             "| arm | target | valid ratio | fallback ratio | exec/s | line % | branch % | func % | unique crash (new/known) | 첫 신규 crash: 발견 k/n · 중앙값 (s) | 첫 crash (known 포함, 참고) 중앙값 (s) |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for arm, targets in result["aggregated"].items():
        for target, a in sorted(targets.items()):
            obs = result["observations"][arm][target]
            med = lambda x: "–" if x is None else "%.2f" % x  # noqa: E731

            def found_cell(found, timed, median):
                # "k/n · median"; when the median covers fewer runs than found a crash (m < k) say so
                cell = "%d/%d · %s" % (found, obs["runs"], med(median))
                return cell if timed == found else cell + " (시간 확인 %d) ⚠" % timed
            lines.append("| %s | `%s`%s | %s | %s | %s | %s | %s | %s | %s (%s/%s) | %s | %s |" % (
                arm, target, TRUNC if (arm, target) in cut_cells else "", fmt(a["valid_ratio"], 3), fmt(a["fallback_ratio"], 3),
                fmt(a["exec_per_sec"], 0), fmt(a["line_pct"], 1),
                fmt(a["branch_pct"], 1), fmt(a["func_pct"], 1), fmt(a["unique_crash"], 1),
                fmt(a["unique_crash_new"], 1), fmt(a["unique_crash_known"], 1),
                found_cell(obs["first_new_crash"]["found"], obs["first_new_crash_timed"],
                           obs["first_new_crash_median_s"]),
                med(obs["first_crash_median_s"]) +
                ("" if obs["first_crash_timed"] == obs["first_crash"]["found"]
                 else " (시간 확인 %d/%d) ⚠" % (obs["first_crash_timed"], obs["first_crash"]["found"]))))
    per_rep = {}
    for r in result["rows"]:
        if r.get("seed") is not None:
            per_rep.setdefault(r["rep"], set()).add(r["seed"])
    if per_rep:
        same = all(len(v) == 1 for v in per_rep.values())            # the same seed for every arm of a rep?
        lines += ["", "## 재현 정보", "",
                  "- libFuzzer `-seed`: " + ", ".join("rep%s = %s" % (k, "/".join(str(s) for s in sorted(v)))
                                                      for k, v in sorted(per_rep.items())) +
                  (" (rep 안에서 모든 arm 동일, " if same else " (**rep 안에서 arm 마다 seed 가 다름**, ") +
                  "재시작 n 번째 segment 는 seed+n)"]
        corpora = sorted({(r["target"], r["seed_corpus_sha256"]) for r in result["rows"] if r.get("seed_corpus_sha256")})
        lines += ["- 초기 시드 corpus sha256: " + ", ".join("`%s` %s" % (t, h[:12]) for t, h in corpora)] if corpora else []
    lines += ["", "## 발견 여부와 관측 시간", "",
              "| arm | target | 실행 수 | crash 발견 / 미발견 | 신규 crash 발견 / 미발견 | 관측 시간 (s) |",
              "|---|---|---|---|---|---|"]
    for arm, targets in result["observations"].items():
        for target, obs in sorted(targets.items()):
            lines.append("| %s | `%s`%s | %d | %d / %d | %d / %d | %s |" % (
                arm, target, TRUNC if (arm, target) in cut_cells else "", obs["runs"], obs["first_crash"]["found"], obs["first_crash"]["not_found"],
                obs["first_new_crash"]["found"], obs["first_new_crash"]["not_found"], fmt(obs["wall_s"])))
    cut = [r for r in result["rows"] if r.get("truncated")]
    invalid_only = [r for r in result["rows"] if r.get("timing_invalid") and not r.get("truncated")]
    if invalid_only:
        lines += ["", "## 시간 지표 무효 (리포트 도중 -9/137 로 죽음, 재시작함, 계약 §3.1)", "",
                  "아래 실행은 발견 시각을 알 수 없어 첫 crash 중앙값·exec/s 에서 뺐다 (캠페인은 계속 진행되어 절단은 아님).", ""]
        lines += ["- %s rep%s `%s`: %s" % (r["arm"], r["rep"], r["target"], r["timing_invalid"]) for r in invalid_only]
    if cut:
        lines += ["", "## ⚠ 절단된 캠페인 (리포트 도중 강제 종료, 계약 §3.1) — 비교 통계에 쓰지 말 것", "",
                  "아래 실행은 크래시 시점에 프로세스가 멈춰 deadline+grace 에 kill 된 **절단 캠페인**이다. finding 은 집계했지만",
                  "발견 시각을 알 수 없어 첫 crash 중앙값·exec/s 에서 뺐고, cases·coverage·valid ratio·fallback ratio·unique crash 도 그 시점까지만의",
                  "값이라 다른 실행과 비교할 수 없다. 표의 해당 (arm, target) 에 ⚠절단 표시. 또 `crash 발견` 횟수에는 포함되지만",
                  "중앙값의 m(시간 확인)에는 빠지므로 두 값이 어긋날 수 있다.", ""]
        lines += ["- %s rep%s `%s`: %s" % (r["arm"], r["rep"], r["target"], r["timing_invalid"]) for r in cut]
    lines += ["", "첫 신규 crash(known 제외)는 \"발견 k/n(run 수)\"와 발견된 실행의 **중앙값**으로 보고한다 (D18 ⑦; 평균·표준편차·유의성 검정 없음).",
              "신규 = known 제외 전체 finding 클래스 (D18 ⑥ 클래스 구분은 아직 미반영).",
              "`first_crash_s`(known 포함)는 참고용이며 JSON `aggregated` 에는 이전처럼 평균·표준편차(발견된 실행만)가 남아 있다. 미발견 실행은 0초나 예산값으로 대체하지 않는다.",
              "각 실행의 관측 시간은 rows/CSV의 wall_s에 남긴다. 첫 crash 보고 방식은 D18 ⑦ 로 확정."]
    if result["delta"]:
        lines += ["", "## Baseline delta (arm 평균 − baseline 평균)", "",
                  "| arm | target | valid ratio | line %p | branch %p | func %p | unique crash | new crash |",
                  "|---|---|---|---|---|---|---|---|"]
        for arm, targets in result["delta"].items():
            for target, d in sorted(targets.items()):
                lines.append("| %s | `%s`%s | %s |" % (arm, target, TRUNC if d.get("truncated") else "", " | ".join(
                    "–" if d[c] is None else "%+.3g" % d[c] for c in DELTA_COLUMNS)))
    notes = []
    if result.get("allow_empty_seeds"):
        notes.append("`--allow-empty-seeds` 로 실행됨 (스모크 전용, 시드 없이 시작한 타깃이 있을 수 있음)")
    if result.get("empty_seed_targets"):
        notes.append("빈 시드로 시작한 타깃: %s" % ", ".join("`%s`" % t for t in result["empty_seed_targets"]))
    if result.get("engine_default_differs"):
        notes.append("두 arm 의 libFuzzer 기본값이 다름: %s (custom mutator 바이너리는 `-len_control` 기본 0, baseline 은 100; "
                     "`libfuzzer.len_control` 를 명시하지 않은 실험)" % ", ".join(result["engine_default_differs"]))
    if notes:
        lines += ["", "## 실행 조건 주의", ""] + ["- " + n for n in notes]
    lines += ["", "unique crash = stack_hash 기준 (minimization 전). exec/s = 케이스 / 재시작 포함 wall-clock."]
    return "\n".join(lines) + "\n"


def markdown_run(name, metrics):
    lines = ["# run %s" % name, "",
             "| target | seed | valid ratio | fallback ratio | exec/s | line % | branch % | func % | unique crash (new/known) | 첫 crash (s) | cases |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for t, m in sorted(metrics.items()):
        def v(x, d=1):
            return "–" if x is None else ("%.*f" % (d, x) if isinstance(x, float) else str(x))
        lines.append("| `%s` | %s | %s | %s | %s | %s | %s | %s | %d (%d/%d) | %s | %d |" % (
            t, "–" if m["seed"] is None else m["seed"], v(m["valid_ratio"], 3), v(m["fallback_ratio"], 3), v(m["exec_per_sec"]), v(m["line_pct"]), v(m["branch_pct"]), v(m["func_pct"]),
            m["unique_crash"], m["unique_crash_new"], m["unique_crash_known"], v(m["first_crash_s"], 2), m["cases"]))
    cut = ["`%s`: %s" % (t, m["timing_invalid"]) for t, m in sorted(metrics.items()) if m.get("timing_invalid")]
    if cut:
        lines += [""] + cut
    return "\n".join(lines) + "\n"


def main():
    if len(sys.argv) != 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        sys.exit(0 if len(sys.argv) == 2 else 2)
    target_dir = Path(sys.argv[1]).resolve()
    if (target_dir / "experiment.json").exists():
        result = experiment_metrics(target_dir)
        write_outputs(target_dir, result, result["rows"])
        md = markdown_experiment(result)
    elif (target_dir / "results.jsonl").exists():
        metrics = run_metrics(target_dir)
        rows = [{"arm": "-", "rep": 0, "target": t, "binary": t, **m} for t, m in metrics.items()]
        result = {"run": target_dir.name, "targets": metrics}
        write_outputs(target_dir, result, rows)
        md = markdown_run(target_dir.name, metrics)
    else:
        sys.stderr.write("ERROR: %s has neither experiment.json nor results.jsonl\n" % target_dir)
        sys.exit(2)
    (target_dir / "metrics.md").write_text(md)
    print(md)
    print("metrics: %s/metrics.{json,csv,md}" % target_dir)


if __name__ == "__main__":
    main()
