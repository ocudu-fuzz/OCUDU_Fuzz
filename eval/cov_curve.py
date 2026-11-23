#!/usr/bin/env python3
"""커버리지 시간축 곡선과 포화 시점 (R4, D28 축1: execs/time-to-saturation).

입력: runner 출력 run 디렉터리(results.jsonl + 각 segment 로그; 한 results.jsonl 에 타깃이 여러 개면 타깃별로 따로 센다) 또는 experiment.py 출력
      <exp>/<arm>/rep<k>/ 구조. 로그의 libFuzzer 줄 `#<execs> NEW cov: <c> ft: <f> ... exec/s: <e>` 를 읽는다.
출력: run 마다 (누적 실행 수, 추정 시각, cov) 점과, 포화 시점 = run 의 최종 최대 cov 에 처음 닿은 지점.
      arm 별 포화 실행 수·추정 시각의 중앙값. --csv 로 곡선 점을 파일로 낸다.

주의 (보고서에 같이 적을 것):
  - x축의 실행 수는 로그의 `#N` 을 segment 마다 이어 붙인 정확한 값이다.
  - 시각은 libFuzzer 가 시각을 찍지 않아 `N / (그 줄의 exec/s)` + 앞 segment 의 duration_s 로 복원한 **추정치**다.
    exec/s 가 0 으로 찍힌 초반 줄은 시각을 0~1초로 두며, 오차는 대략 1초 안팎이다(중간발표 A8·A9 와 같은 방식).
  - cov 는 libFuzzer 가 센 도달 코드 지점 수이고 llvm-cov % 와 다른 지표다. segment 가 재시작되면 cov 가 이전 값에서 다시
    올라오므로 누적 최대값을 쓴다.
사용: python3 eval/cov_curve.py <run 또는 exp 디렉터리> [--csv out.csv]
"""
import argparse
import csv
import json
import re
import statistics
import sys
from pathlib import Path

LINE = re.compile(r"^#(\d+)\s+(?:INITED|NEW|REDUCE|pulse|DONE|RELOAD)\s*.*?\bcov:\s*(\d+)(?:.*?\bexec/s:\s*(\d+))?")


def run_dirs(root):
    root = Path(root)
    if (root / "results.jsonl").exists():
        return [(root.parent.name if root.name.startswith("rep") else "run", root.name, root)]
    out = []
    for p in sorted(root.rglob("results.jsonl")):
        rep = p.parent.name.startswith("rep")
        out.append((p.parent.parent.name if rep else p.parent.name, p.parent.name, p.parent))
    return out


def load_by_target(run_dir):
    """results.jsonl 한 개에 타깃 여러 개의 record 가 들어 있을 수 있다(M4·축 1). 타깃별로 나눠 돌려준다."""
    recs = [json.loads(x) for x in (run_dir / "results.jsonl").read_text().splitlines() if x.strip()]
    by = {}
    for r in recs:
        by.setdefault(r.get("target", "?").replace("_fa_fuzzer", "_fuzzer"), []).append(r)  # FA 바이너리 이름을 기본 바이너리 이름으로 묶는다
    return by


def curve(run_dir, recs):
    """[(cum_execs, est_time_s, cov_max)] over one target's records, one point per cov increase."""
    recs = sorted(recs, key=lambda r: r["segment"])
    pts, best, exec_off, t_off = [], 0, 0, 0.0
    for r in recs:
        log = run_dir / r["log"]
        seg_last = 0
        if log.exists():
            for line in log.read_text(errors="replace").splitlines():
                m = LINE.match(line)
                if not m:
                    continue
                n, cov, eps = int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
                seg_last = max(seg_last, n)
                if cov > best:
                    best = cov
                    t = t_off + (n / eps if eps > 0 else 0.0)
                    pts.append((exec_off + n, round(t, 2), cov))
        exec_off += max(seg_last, 0)
        t_off += r.get("duration_s") or 0.0
    return pts


def saturation(pts):
    """First point that reached the run's final max cov."""
    return pts[-1] if pts else None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path")
    ap.add_argument("--csv", default=None)
    args = ap.parse_args()
    runs = run_dirs(args.path)
    if not runs:
        sys.exit("results.jsonl 을 찾지 못함: %s" % args.path)
    rows, per = [], {}
    for arm, rep, d in runs:
        for target, recs in sorted(load_by_target(d).items()):
            pts = curve(d, recs)
            sat = saturation(pts)
            for e, t, c in pts:
                rows.append((arm, rep, target, e, t, c))
            if sat:
                per.setdefault((target, arm), []).append(sat)
            print("%s %s %s: 최종 cov %s, 포화 실행 수 %s, 추정 시각 %s s" %
                  (target, arm, rep, sat[2] if sat else "-", sat[0] if sat else "-", sat[1] if sat else "-"))
    print("\n| 타깃 | arm | run 수 | 최종 cov (중앙값) | 포화 실행 수 (중앙값) | 포화 추정 시각 s (중앙값) |\n|---|---|---|---|---|---|")
    for (target, arm), sats in sorted(per.items()):
        med = lambda i: "%.4g" % statistics.median(s[i] for s in sats)  # noqa: E731
        print("| %s | %s | %d | %s | %s | %s |" % (target, arm, len(sats), med(2), med(0), med(1)))
    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["arm", "rep", "target", "cum_execs", "est_time_s", "cov"])
            w.writerows(rows)


if __name__ == "__main__":
    main()
