#!/usr/bin/env python3
"""eval/plot_results.py — baseline 실험 결과의 요약표(summary.md)와 그래프(PNG)를 만든다. (R4)

입력 : runner/metrics.py가 만든 metrics.csv (run 1회 = 1행, long format)
출력 : <out>/summary.md, <out>/<metric>.png
사용 : python3 eval/plot_results.py out/experiments/<name>-<stamp>/metrics.csv --out out/plots
       python3 eval/plot_results.py --demo --out out/plots_demo      # 모의 데이터(그림에 MOCK 표시)

※ COLUMNS는 runner/metrics.py(#18)의 CSV 헤더에 맞춰 두었다(2026-10-19). field-aware arm의 실제 이름이 다르면 ARM_ALIASES에 추가한다.
※ 의존성: matplotlib 하나. 통계는 표준 라이브러리로 직접 계산(정확검정).
"""
import argparse
import csv
import itertools
import math
import random
import statistics
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# ── 입력 스키마 (★ #18 metrics.csv 확정 후 오른쪽 값만 수정) ─────────────────────
COLUMNS = {
    "target": "target",            # metrics.py의 논리 타깃명: mac_ul_sch, rlc_um_data_sn6, ...
    "arm": "arm",                  # baseline(=default) 와 field-aware (ARM_ALIASES 참조)
    "run": "rep",
    "valid_ratio": "valid_ratio",
    "exec_s": "exec_per_sec",
    "line_cov": "line_pct",
    "branch_cov": "branch_pct",
    "unique_crash": "unique_crash",
    "unique_crash_new": "unique_crash_new",
    # 중도절단 지표(미발견이면 빈칸). known 시그니처는 매 run 초반에 나와 정보가 없으므로 '신규' 기준 — R4 정의 확인 필요
    "first_crash_s": "first_new_crash_s",
}

ARMS = [("default", "default (libFuzzer)"), ("field_aware", "field-aware")]
# metrics.csv의 arm 이름 → 내부 이름. 여기 없는 arm(예: skip-known)은 비교에서 제외하고 경고만 낸다.
ARM_ALIASES = {"baseline": "default", "default": "default",
               "field_aware": "field_aware", "field-aware": "field_aware", "fa": "field_aware"}
# 팔레트: dataviz 검증 통과(blue/orange 인접쌍 CVD ΔE 24.7, normal ΔE 33.6, 대비 3:1 이상)
COLOR = {"default": "#2a78d6", "field_aware": "#eb6834"}
MARKER = {"default": "o", "field_aware": "D"}   # 색 외 보조 구분(모양)

# key: (제목, 비율형 여부, 로그축 여부)
METRICS = {
    "valid_ratio": ("Valid ratio (%)", True, False),
    "line_cov": ("Line coverage (%)", True, False),
    "branch_cov": ("Branch coverage (%)", True, False),
    "exec_s": ("Exec/s", False, True),
    "unique_crash": ("Unique crash (stack_hash)", False, False),
    "unique_crash_new": ("Unique NEW crash (excl. known)", False, False),
    "first_crash_s": ("Time to first NEW crash (s)", False, False),
}

SURFACE, INK, INK2, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df"


# ── 로딩 ───────────────────────────────────────────────────────────────────────
def _num(x):
    if x is None or str(x).strip() == "":
        return None
    try:
        return float(x)
    except ValueError:
        return None


def load(path):
    rows, skipped = [], set()
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            arm = ARM_ALIASES.get(r[COLUMNS["arm"]])
            if arm is None:
                skipped.add(r[COLUMNS["arm"]])
                continue
            row = {"target": r[COLUMNS["target"]], "arm": arm}
            for k in METRICS:
                row[k] = _num(r.get(COLUMNS[k]))
            rows.append(row)
    if skipped:
        print(f"warning: 비교에서 제외한 arm: {sorted(skipped)} (ARM_ALIASES에 없음)", file=sys.stderr)
    # 비율형은 0~1이면 %로 환산(이미 %면 그대로)
    for k, (_, is_ratio, _) in METRICS.items():
        if not is_ratio:
            continue
        vals = [r[k] for r in rows if r[k] is not None]
        if vals and max(vals) <= 1.0:
            for r in rows:
                if r[k] is not None:
                    r[k] *= 100.0
    return rows


def demo_rows():
    rnd = random.Random(7)
    targets = ["mac_ul", "rlc_um6", "rlc_um12", "rlc_am12", "rlc_am18", "rlc_status12", "rlc_status18"]
    rows = []
    for t in targets:
        base_cov = rnd.uniform(30, 55)
        base_exec = 8000 if t == "mac_ul" else rnd.uniform(5e4, 4e5)
        for arm in ("default", "field_aware"):
            gain = 1.0 if arm == "default" else rnd.uniform(1.05, 1.5)
            for run in range(5):
                rows.append({
                    "target": t, "arm": arm,
                    "valid_ratio": min(99, rnd.gauss(55 * (1 if arm == "default" else 1.25), 4)),
                    "line_cov": rnd.gauss(base_cov * gain, 1.5),
                    "branch_cov": rnd.gauss(base_cov * 0.8 * gain, 1.5),
                    "exec_s": rnd.gauss(base_exec * (1 if arm == "default" else 0.85), base_exec * 0.05),
                    "unique_crash": float(rnd.randint(0, 1 if arm == "default" else 3)),
                    "unique_crash_new": float(rnd.randint(0, 1 if arm == "default" else 2)),
                    "first_crash_s": rnd.choice([None, rnd.uniform(20, 590)]),
                })
    return rows, True


# ── 통계 ───────────────────────────────────────────────────────────────────────
def mean_std(v):
    if not v:
        return None, None
    return statistics.fmean(v), (statistics.stdev(v) if len(v) > 1 else None)


def mwu_exact_p(a, b):
    """Mann-Whitney 정확검정(양측, 동점은 평균 순위의 순열검정). 표본이 작을 때만."""
    n1, n2 = len(a), len(b)
    if n1 < 2 or n2 < 2 or math.comb(n1 + n2, n1) > 300000:
        return None
    vals = a + b
    n = len(vals)
    order = sorted(range(n), key=vals.__getitem__)
    rank = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and vals[order[j + 1]] == vals[order[i]]:
            j += 1
        for k in range(i, j + 1):
            rank[order[k]] = (i + j) / 2 + 1
        i = j + 1
    obs = abs(sum(rank[:n1]) - n1 * (n + 1) / 2)
    hit = total = 0
    for comb in itertools.combinations(range(n), n1):
        total += 1
        if abs(sum(rank[k] for k in comb) - n1 * (n + 1) / 2) >= obs - 1e-9:
            hit += 1
    return hit / total


# ── 요약표 ─────────────────────────────────────────────────────────────────────
def fmt(x, key):
    if x is None:
        return "-"
    return f"{x:,.0f}" if key == "exec_s" else f"{x:.1f}"


def group(rows):
    g = defaultdict(lambda: defaultdict(list))
    for r in rows:
        g[(r["target"], r["arm"])]["_n"].append(1)
        for k in METRICS:
            if r[k] is not None:
                g[(r["target"], r["arm"])][k].append(r[k])
            else:
                g[(r["target"], r["arm"])].setdefault(k, [])
    return g


def write_summary(rows, out, mock):
    g = group(rows)
    targets = sorted({r["target"] for r in rows})
    lines = []
    if mock:
        lines += ["> ⚠ MOCK DATA — 발표·보고서에 사용 금지", ""]
    lines += ["# baseline 결과 요약", "",
              "값은 평균 ± 표준편차(반복 n). Δ = field-aware − default. p = Mann-Whitney 정확검정(양측)."
              " 5 vs 5일 때만 유의성 판단에 쓸 수 있다(3 vs 3은 최소 p = 0.1).", ""]
    for key, (title, _, _) in METRICS.items():
        lines += [f"## {title}", "",
                  "| 타깃 | default | field-aware | Δ | p | n |", "|---|---|---|---|---|---|"]
        for t in targets:
            a, b = g[(t, "default")][key], g[(t, "field_aware")][key]
            ma, sa = mean_std(a)
            mb, sb = mean_std(b)

            na, nb = len(g[(t, "default")]["_n"]), len(g[(t, "field_aware")]["_n"])

            def cell(m, s):
                return "-" if m is None else fmt(m, key) + (f" ± {fmt(s, key)}" if s is not None else "")

            if key == "first_crash_s":
                # 중도절단 지표: 발견 비율과 발견된 run의 중앙값만 보고(평균·p 없음)
                def crash_cell(v, n):
                    return f"발견 {len(v)}/{n}" + (f", 중앙값 {fmt(statistics.median(v), key)}s" if v else "")
                lines.append(f"| {t} | {crash_cell(a, na)} | {crash_cell(b, nb)} | - | - | {na} vs {nb} |")
                continue
            delta = None if ma is None or mb is None else mb - ma
            p = mwu_exact_p(a, b)
            note = f"{na} vs {nb}"
            lines.append(f"| {t} | {cell(ma, sa)} | {cell(mb, sb)} | "
                         f"{'-' if delta is None else ('+' if delta > 0 else '') + fmt(delta, key)} | "
                         f"{'-' if p is None else f'{p:.3f}'} | {note} |")
        lines.append("")
    (out / "summary.md").write_text("\n".join(lines), encoding="utf-8")


# ── 그래프 ─────────────────────────────────────────────────────────────────────
def plot_metric(rows, key, out, mock, budget_s):
    title, _, log = METRICS[key]
    g = group(rows)
    targets = sorted({r["target"] for r in rows})
    fig, ax = plt.subplots(figsize=(max(7.0, 1.25 * len(targets) + 2.5), 4.4), dpi=160)
    fig.patch.set_facecolor(SURFACE)
    ax.set_facecolor(SURFACE)
    censored_seen = False
    for ti, t in enumerate(targets):
        for ai, (arm, _) in enumerate(ARMS):
            vals = g[(t, arm)][key]
            n_total = len(g[(t, arm)]["_n"])
            x0 = ti + (-0.17 if ai == 0 else 0.17)
            if key == "first_crash_s":
                miss = max(n_total - len(vals), 0)
                if miss:
                    censored_seen = True
                    ax.scatter([x0] * miss, [budget_s] * miss, s=30, marker=MARKER[arm],
                               facecolors="none", edgecolors=COLOR[arm], linewidths=1.4, zorder=3)
            if not vals:
                continue
            offs = [0.0] if len(vals) == 1 else [(-0.07 + 0.14 * i / (len(vals) - 1)) for i in range(len(vals))]
            ax.scatter([x0 + o for o in offs], vals, s=30, marker=MARKER[arm], color=COLOR[arm],
                       edgecolors=SURFACE, linewidths=1.0, zorder=4)
            if key == "first_crash_s":
                continue  # 중도절단 지표는 평균·표준편차를 그리지 않고 점만 보여준다
            m, s = mean_std(vals)
            ax.hlines(m, x0 - 0.12, x0 + 0.12, color=COLOR[arm], linewidth=2, zorder=3)
            if s:
                ax.vlines(x0, m - s, m + s, color=COLOR[arm], linewidth=1.2, zorder=2)
    ax.set_xticks(range(len(targets)))
    ax.set_xticklabels(targets, rotation=20, ha="right", color=INK2, fontsize=9)
    ax.set_ylabel(title, color=INK2, fontsize=10)
    ax.tick_params(axis="y", colors=INK2, labelsize=9)
    if log:
        ax.set_yscale("log")
    elif key not in ("unique_crash",):
        ax.set_ylim(bottom=0)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    for sp in ("left", "bottom"):
        ax.spines[sp].set_color(GRID)
    handles = [plt.Line2D([], [], marker=MARKER[a], color=COLOR[a], linestyle="", markersize=6, label=lbl)
               for a, lbl in ARMS]
    if censored_seen:
        handles.append(plt.Line2D([], [], marker="o", markerfacecolor="none", markeredgecolor=INK2,
                                  linestyle="", markersize=6, label=f"not found (plotted at {budget_s:g}s)"))
    ax.legend(handles=handles, frameon=False, loc="lower center", bbox_to_anchor=(0.5, 1.0),
              ncol=len(handles), fontsize=9, labelcolor=INK2)
    if mock:
        fig.text(0.5, 0.5, "MOCK DATA - do not present", ha="center", va="center",
                 fontsize=26, color=INK2, alpha=0.18, rotation=20)
    fig.tight_layout()
    fig.savefig(out / f"{key}.png", facecolor=SURFACE)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv", nargs="?", help="metrics.csv")
    ap.add_argument("--out", default="out/plots")
    ap.add_argument("--demo", action="store_true", help="모의 데이터로 형식만 확인")
    ap.add_argument("--budget-s", type=float, default=600.0, help="미발견 crash를 찍을 예산 시간(초)")
    a = ap.parse_args()
    if a.demo:
        rows, mock = demo_rows()
    elif a.csv:
        rows, mock = load(a.csv), False
    else:
        ap.error("metrics.csv 경로 또는 --demo 필요")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    write_summary(rows, out, mock)
    for key in METRICS:
        plot_metric(rows, key, out, mock, a.budget_s)
    print(f"wrote {out}/summary.md and {len(METRICS)} PNGs" + (" (MOCK)" if mock else ""))


if __name__ == "__main__":
    sys.exit(main())
