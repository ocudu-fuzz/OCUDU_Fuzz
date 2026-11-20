#!/usr/bin/env python3
"""재현축 분석 (R4): 알려진 crash(MAC-LBSR-A/B)에 arm별로 얼마나 빨리 닿았는가.

입력: runner/experiment.py 출력 디렉터리 <exp>/<arm>/rep<k>/results.jsonl (skip-known OFF 빌드로 돌린 것)
출력: 서명별·arm별 발견률(k/n), 첫 적중 시각과 첫 적중까지 누적 실행 수의 중앙값, 두 arm 비교 검정.

규칙 (eval/repro-axis-design.md §3):
  - 첫 적중 = 해당 서명의 known id 가 처음 붙은 finding record. 시각 = record.elapsed_s(그 segment 가 crash 로 끝나므로 crash 시각),
    누적 실행 수 = record.cases_total (그 segment 까지의 합).
  - 미적중 run 은 예산값으로 바꾸지 않고 관측 중단(censored)으로 둔다. 시각은 예산 초, 실행 수는 run 전체 cases_total 에서 중단.
  - timing_valid=false 인 record 의 시각은 쓰지 않는다(시각 분석에서 제외, 실행 수는 참고).
  - 검정: log-rank(중단 반영) 한 개를 주 검정으로, 발견 run 만의 Mann-Whitney 는 참고로 보고한다. n 이 작으면 의미 있는 p 가 안 나온다.

사용: python3 eval/repro_analysis.py <exp 출력 디렉터리> [--budget-s 120]
"""
import argparse
import json
import re
import statistics
import sys
import warnings
from pathlib import Path

FINDING = {"sanitizer", "abort", "leak", "timeout", "oom", "deadly_signal", "target_exited", "libfuzzer"}


def load_runs(exp_dirs):
    """results.jsonl 을 깊이 상관없이 찾는다. arm = rep<k> 폴더의 부모 이름(없으면 results.jsonl 폴더 이름).
    여러 실험 폴더를 받아 합칠 수 있다(예: passthrough 를 따로 돌린 폴더). 합칠 때는 보고서에 '같은 실험 안이 아님'을 적을 것."""
    runs = []
    for exp_dir in exp_dirs:
        for i, path in enumerate(sorted(Path(exp_dir).rglob("results.jsonl"))):
            m = re.fullmatch(r"rep(\d+)", path.parent.name)
            rep = int(m.group(1)) if m else i
            arm = path.parent.parent.name if m else path.parent.name
            recs = [json.loads(x) for x in path.read_text().splitlines() if x.strip()]
            recs.sort(key=lambda r: r["segment"])
            runs.append({"arm": arm, "rep": rep, "records": recs})
    return runs


def first_hit(records, sig):
    """(time_s or None, cases, hit?) for the first finding record carrying known id `sig`."""
    for r in records:
        if r["class"] in FINDING and r.get("known") == sig:
            t = r.get("elapsed_s") if r.get("timing_valid", True) else None
            return t, r.get("cases_total"), True
    last = records[-1] if records else {}
    return None, last.get("cases_total"), False


def summarize(runs, sigs, budget_s):
    arms = sorted({r["arm"] for r in runs})
    out = {}
    for sig in sigs:
        out[sig] = {}
        for arm in arms:
            rows = [first_hit(r["records"], sig) for r in runs if r["arm"] == arm]
            hit = [x for x in rows if x[2]]
            out[sig][arm] = {
                "n": len(rows), "found": len(hit),
                "times": [t for t, _, _ in hit if t is not None],
                "cases": [c for _, c, _ in hit if c is not None],
                "time_unknown": sum(1 for t, _, _ in hit if t is None),
                "all_cases": [(c, h) for _, c, h in rows if c is not None],
                "all_times": [(t if h else budget_s, h) for t, _, h in rows if (t is not None or not h)],
            }
    return out


def med(xs):
    return "-" if not xs else ("%.4g" % statistics.median(xs))


def logrank(a, b):
    """log-rank p (right-censored). a,b = [(value, found)]. None if scipy is missing or a group is empty."""
    try:
        from scipy import stats
    except ImportError:
        return None
    if not a or not b or not any(f for _, f in a + b):   # 적중이 하나도 없으면 검정 불가
        return None
    mk = lambda xs: stats.CensoredData(uncensored=[v for v, f in xs if f], right=[v for v, f in xs if not f])  # noqa: E731
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            p = stats.logrank(mk(a), mk(b)).pvalue
    except Exception:
        return None
    return None if p != p else p   # NaN(한쪽 분산 0 등)은 n/a


def mwu(a, b):
    try:
        from scipy import stats
    except ImportError:
        return None
    if len(a) < 2 or len(b) < 2:
        return None
    return stats.mannwhitneyu(a, b, alternative="two-sided").pvalue


def report(summary, pair):
    lines = []
    for sig, per_arm in summary.items():
        lines += ["", "### %s" % sig, "", "| arm | 발견 k/n | 시각 중앙값(s) | 누적 실행 수 중앙값 | 시각 불명 |", "|---|---|---|---|---|"]
        for arm, s in per_arm.items():
            lines.append("| %s | %d/%d | %s | %s | %d |" % (arm, s["found"], s["n"], med(s["times"]), med(s["cases"]), s["time_unknown"]))
        if pair and all(a in per_arm for a in pair):
            a, b = per_arm[pair[0]], per_arm[pair[1]]
            fmt = lambda p: "n/a" if p is None else "%.3g" % p  # noqa: E731
            lines += ["", "- %s vs %s" % pair,
                      "- log-rank p (실행 수, 중단 반영): %s" % fmt(logrank(a["all_cases"], b["all_cases"])),
                      "- log-rank p (시각, 중단 반영): %s" % fmt(logrank(a["all_times"], b["all_times"])),
                      "- Mann-Whitney p (발견 run 만, 실행 수, 참고): %s" % fmt(mwu(a["cases"], b["cases"]))]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("exp_dir", nargs="+", help="실험 폴더(여러 개면 합침)")
    ap.add_argument("--budget-s", type=float, default=120.0, help="예산 초(미적중 run 의 중단 시각)")
    ap.add_argument("--sigs", default="MAC-LBSR-A,MAC-LBSR-B")
    ap.add_argument("--pair", default="baseline,field-aware", help="비교할 두 arm 이름")
    args = ap.parse_args()
    runs = load_runs(args.exp_dir)
    if not runs:
        sys.exit("results.jsonl 을 찾지 못함: %s" % args.exp_dir)
    pair = tuple(args.pair.split(","))
    print("# 재현축 결과: %s (run %d개)" % (" + ".join(args.exp_dir), len(runs)))
    print(report(summarize(runs, args.sigs.split(","), args.budget_s), pair))


if __name__ == "__main__":
    main()
