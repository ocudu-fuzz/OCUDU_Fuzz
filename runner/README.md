# runner

주인: R1

배치 실행·로그 수집. 하니스↔러너 계약(입력 주입·로그 포맷·종료코드) → [docs/contracts/harness-runner.md](../docs/contracts/harness-runner.md)

| 파일 | 용도 |
|---|---|
| `run.py` | 하니스들을 시간 예산만큼 병렬 실행, 크래시 후 재시작, run record(JSONL)·요약 기록 |
| `selftest.sh` | `r1_contract_probe` 로 종료코드·분류가 계약과 같은지 확인 (빌드 후 매번) |
| `experiment.py` | R4 축1 비교 실험: 비교군(baseline / field-aware) × N회 반복, 같은 seed·예산, 비교군 순차 실행 |
| `experiments/*.json` | 실험 설정 (`m4-prelim.json` = M4 예비 10,000 케이스, `m6-axis1.json` = M6 100,000 × 3회) |
| `metrics.py` | 지표 수집기: R4 지표(valid ratio, exec/s, coverage, unique crash, 첫 crash 시간, baseline delta) → json/csv/md. [설명](metrics.md) |
| `coverage.py` | corpus 를 coverage 빌드로 재실행 → llvm-cov line/branch/function (MAC/RLC 파일 한정) |
| [`coverage-baseline.md`](coverage-baseline.md) | 2026-10-12 coverage 기준값 |

## 사용

```bash
./scripts/build.sh
./runner/selftest.sh
python3 runner/run.py --targets all --time 600                  # 모든 *_fuzzer, 타깃당 10분
python3 runner/run.py --targets rlc_um_data_sn6_fuzzer --time 60 --seed-dir /tmp/seeds
python3 runner/run.py --targets all --runs 10000 --mode baseline          # 케이스 예산 (R4 '케이스 수')
python3 runner/experiment.py runner/experiments/m4-prelim.json --coverage  # baseline 3회 + coverage
python3 runner/run.py --help
```

결과는 `out/runs/<run_id>/` (커밋 안 함): `run.json`, `results.jsonl`, `summary.json`, `<target>/{corpus,artifacts,logs}/`.
종료 상태: 0 신규 없음 · 1 신규 후보 있음 · 2 인프라/계약 위반.

시드 탐색 순서: `--seed-dir/<target>/` → `corpus/<layer>/<target>/` → `corpus/<layer>/`.
