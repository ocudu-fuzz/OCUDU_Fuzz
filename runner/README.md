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
리포트 도중 강제 종료된 finding(WSL2, 경고 `report_despite_kill`, 계약 §3.1)은 finding 으로 집계하지만 record 에
`timing_valid: false` 가 붙고 그 타깃의 시간 지표는 빈칸이 된다. `experiment.py` 는 이런 run 이 있으면 기본으로
실패하고, `--allow-salvaged` 를 줄 때만 계속한다.
**종료코드 124 로 구제된 run 은 크래시 시점에서 멈춘 절단 캠페인**(deadline+grace 에 kill, 재시작 없음)이므로 시간 지표뿐 아니라
cases·coverage·valid ratio·unique crash 도 **비교 통계에 쓰지 말 것**(`--allow-salvaged` 로 끝까지 돌렸어도 같다; `metrics` 가 ⚠절단 표시).
-9/137 로 구제된 run 은 재시작하므로 절단은 아니고 "시간 지표 무효"로만 표시한다.
WSL2 처럼 리포트 도중 멈추는 환경에서는 `oracle/noise_baseline.py` 결과도 무의미하다 (known 크래시 비율·exec/s 를 `-` 로 표시).

시드 탐색 순서: `--seed-dir/<target>/` → `corpus/<layer>/<target>/` → `corpus/<layer>/`.

## 비교 실험의 공통 입력과 coverage

`experiment.py`는 논리적 타깃마다 시드를 한 번 복사해 고정하고 모든 arm·반복에 공유한다.
설정의 `seed_corpora`로 논리적 타깃별 경로를 지정하거나, `seed_dir/<logical>/`에 둔다.
기존 `seed_dir/<baseline binary>/`도 지원한다. 지정한 경로가 없으면 기본 corpus로 넘어가지 않고 실패한다.
시드 경로를 지정하지 않으면 baseline 바이너리의 기존 탐색 규칙을 한 번 적용하며, 시드가 없을 때는
모든 arm이 동일한 빈 corpus로 시작한다. 빈 디렉터리도 명시적으로 지정할 수 있다.

```json
{
  "name": "paired-status12",
  "reps": 1,
  "budget": {"cases": 1000},
  "seed_corpora": {"status12": "/absolute/path/to/status12-seeds"},
  "coverage_targets": {"status12": "rlc_am_status_sn12_fuzzer"},
  "arms": {
    "baseline": {"status12": "rlc_am_status_sn12_fuzzer"},
    "field-aware": {"status12": "rlc_am_status_sn12_fa_fuzzer"}
  }
}
```

위 예시는 실행 경로 설명용이며 M4/M6의 확정된 실험 설정이 아니다. field-aware 바이너리는 별도 준비가 필요하다.
`coverage_targets`를 지정하면 두 arm의 corpus를 해당 coverage 바이너리로 재실행하고, 결과는 원래 arm의
타깃 이름으로 기록한다. 생략하면 각 퍼징 바이너리와 같은 이름의 coverage 바이너리가 필요하다.

실험 시작 전 두 arm의 논리적 타깃 집합·바이너리·coverage 대응을 검사한다. `experiment.json`에는
시드 파일별 SHA-256, corpus 해시, 고정 경로, coverage 대응을 기록한다. 러너는 `--seed-map`을 통해
정확한 디렉터리를 읽고 초기 corpus 해시를 각 record에 남긴다. 실험은 해시가 다르면 실패한다.
coverage의 타깃 누락·빈 corpus는 종료 코드 2이며, 성공 코드가 반환돼도 필수 측정값이 없으면 실험은 실패한다.

결정 필요(R4): 최종 coverage 재실행 바이너리와 대상 파일 범위, M4/M6 시간·반복 수 및 타깃 병렬도.
이 PR은 위 정책을 확정하거나 기존 실험 예산을 변경하지 않는다.
