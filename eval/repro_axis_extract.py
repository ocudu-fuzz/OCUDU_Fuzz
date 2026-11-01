#!/usr/bin/env python3
"""재현축(D28) 결과 추출: arm·rep별 '목표 known 크래시를 처음 만난 시각·execs'.

runner/metrics.py 의 first_crash_s 는 *아무* finding(MAC-LBSR-B, timeout 등 포함)의 첫 시각이라 이 축의 주지표가 아니다.
이 스크립트는 results.jsonl 에서 known == 목표 시그니처(기본 MAC-LBSR-A)인 첫 레코드를 찾는다.

  python3 eval/repro_axis_extract.py out/experiments/repro-axis-mac-pilot-<stamp> [더 많은 실험 디렉터리 ...]
  옵션: --signature MAC-LBSR-A  --csv out.csv  --allow-skip-on (테스트용; 공식 결과에 쓰지 말 것)

출력: rep별 표(stdout, CSV 선택) + arm별 요약 "발견 k/n · 발견 run 중앙값 (최소~최대)" (D18⑦).
값의 뜻
  first_s      목표 크래시가 난 세그먼트가 끝난 시점의 run 시작 기준 벽시계(초). 프로세스 기동·시드 로드 포함.
  first_execs  그 세그먼트까지의 누적 실행 수(cases_total). 기동 시간 영향을 받지 않아 arm 비교의 1순위 값.
  timing_valid=False(킬 뒤 회수된 리포트)면 발견은 세지만 시각·execs 는 비운다.
"""
import argparse
import csv
import json
import statistics
import sys
from pathlib import Path

LBSR_IDS = ("MAC-LBSR-A", "MAC-LBSR-B")
FINDING_CLASSES = {"sanitizer", "abort", "leak", "timeout", "oom", "deadly_signal", "target_exited", "libfuzzer"}


def load_records(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def first_where(records, pred):
    return next((r for r in records if pred(r)), None)


def point(rec):
    """(found, seconds, execs) for a finding record; time/execs empty when the record's timing is not valid."""
    if rec is None:
        return False, None, None
    if not rec.get("timing_valid", True):
        return True, None, None
    return True, rec.get("elapsed_s"), rec.get("cases_total")


def rep_row(exp_name, arm, rep_dir, signature):
    records = load_records(rep_dir / "results.jsonl")
    run_json = json.loads((rep_dir / "run.json").read_text()) if (rep_dir / "run.json").exists() else {}
    build = run_json.get("build_info", {})
    found, t, n = point(first_where(records, lambda r: r.get("known") == signature))
    any_found, any_t, any_n = point(first_where(records, lambda r: r.get("known") in LBSR_IDS))
    first_any = first_where(records, lambda r: r.get("class") in FINDING_CLASSES)
    execs = sum(r.get("stats", {}).get("execs", 0) for r in records)
    secs = sum(r.get("duration_s", 0) for r in records)
    stats_last = next((r["stats"] for r in reversed(records) if r.get("stats", {}).get("cov") is not None), {})
    vin = sum(r["valid"]["inputs"] for r in records if r.get("valid"))
    vacc = sum(r["valid"]["accepted"] for r in records if r.get("valid"))
    return {
        "experiment": exp_name, "arm": arm, "rep": rep_dir.name,
        "seed": records[0].get("seed") if records else None,
        "skip_known": build.get("skip_known", "unrecorded"),
        "found": found, "first_s": t, "first_execs": n,
        "lbsr_any_found": any_found, "lbsr_any_first_s": any_t, "lbsr_any_first_execs": any_n,
        "first_finding_known": (first_any or {}).get("known"),
        "target_hits": sum(r.get("known") == signature for r in records),
        "segments": len(records),
        "exec_per_sec": int(execs / secs) if secs else None,
        "cov": stats_last.get("cov"), "ft": stats_last.get("ft"),
        "valid_ratio": round(vacc / vin, 4) if vin else None,
    }


def summarize(values, total):
    """D18⑦: '발견 k/n · 발견 run 중앙값 (min~max)'. 시각이 비어 있는 발견은 k 에 들고 중앙값에서는 빠진다(m 표시)."""
    timed = sorted(v for v in values if v is not None)
    k = len(values)
    if not timed:
        return "%d/%d · —" % (k, total)
    med = statistics.median(timed)
    note = "" if len(timed) == k else " (시간 확인 %d) ⚠" % len(timed)
    return "%d/%d · %s (%s~%s)%s" % (k, total, fmt(med), fmt(timed[0]), fmt(timed[-1]), note)


def fmt(v):
    return ("%.1f" % v) if isinstance(v, float) and v < 1000 else "{:,}".format(int(v))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("exp_dirs", nargs="+", type=Path)
    ap.add_argument("--signature", default=None, help="기본: experiment.json 의 config.repro_axis.target_signature 또는 MAC-LBSR-A")
    ap.add_argument("--csv", type=Path)
    ap.add_argument("--allow-skip-on", action="store_true")
    args = ap.parse_args()

    rows = []
    for exp_dir in args.exp_dirs:
        index = json.loads((exp_dir / "experiment.json").read_text())
        sig = args.signature or index.get("config", {}).get("repro_axis", {}).get("target_signature", "MAC-LBSR-A")
        if index.get("status") != "completed":
            print("WARNING: %s status=%s" % (exp_dir.name, index.get("status")), file=sys.stderr)
        for arm in index["config"]["arms"]:
            for rep_dir in sorted((exp_dir / arm).glob("rep*"), key=lambda p: int(p.name[3:] or 0)):
                if (rep_dir / "results.jsonl").exists():
                    rows.append(rep_row(index["name"], arm, rep_dir, sig))

    bad = [r for r in rows if r["skip_known"] != "OFF"]
    if bad and not args.allow_skip_on:
        sys.exit("ERROR: skip_known != OFF 인 run %d개 (%s ...). 재현축은 skip-known OFF 빌드만 유효하다."
                 % (len(bad), "%s/%s/%s=%s" % (bad[0]["experiment"], bad[0]["arm"], bad[0]["rep"], bad[0]["skip_known"])))

    cols = list(rows[0]) if rows else []
    print("\t".join(cols))
    for r in rows:
        print("\t".join("" if r[c] is None else str(r[c]) for c in cols))
    if args.csv and rows:
        with args.csv.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(rows)

    print("\n## 요약 (발견 k/n · 발견 run 중앙값 (최소~최대); known 크래시 = 정답지, 신규 아님)")
    print("| 실험 | arm | 목표 첫 발견 초 | 목표 첫 발견 execs | LBSR A/B 아무거나 execs | exec/s 중앙값 | cov 중앙값 | ft 중앙값 | valid 중앙값 |")
    print("|---|---|---|---|---|---|---|---|---|")
    groups = {}
    for r in rows:
        groups.setdefault((r["experiment"], r["arm"]), []).append(r)
    for (exp, arm), rs in groups.items():
        n = len(rs)
        hit = [r for r in rs if r["found"]]
        anyhit = [r for r in rs if r["lbsr_any_found"]]

        def med(key):
            vals = [r[key] for r in rs if r[key] is not None]
            return fmt(statistics.median(vals)) if vals else "—"
        print("| %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            exp, arm, summarize([r["first_s"] for r in hit], n), summarize([r["first_execs"] for r in hit], n),
            summarize([r["lbsr_any_first_execs"] for r in anyhit], n),
            med("exec_per_sec"), med("cov"), med("ft"), med("valid_ratio")))
    print("\n미발견 run 은 '예산(초) 안에 못 찾음'(우측 중도절단)이다. 발견 run 중앙값만 비교하면 k 가 다른 arm 사이에서 편향된다 → k/n 을 먼저 읽을 것.")


if __name__ == "__main__":
    main()
