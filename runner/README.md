# runner

주인: R1

배치 실행·로그 수집. 하니스↔러너 계약(입력 주입·로그 포맷·종료코드) → [docs/contracts/harness-runner.md](../docs/contracts/harness-runner.md)

| 파일 | 용도 |
|---|---|
| `run.py` | 하니스들을 시간 예산만큼 병렬 실행, 크래시 후 재시작, run record(JSONL)·요약 기록 |
| `selftest.sh` | `r1_contract_probe` 로 종료코드·분류가 계약과 같은지 확인 (빌드 후 매번) |
| `experiment.py` | R4 축1 비교 실험: 비교군(baseline / field-aware) × N회 반복, 같은 seed·예산, 비교군 순차 실행 |
| `experiments/*.json` | 실험 설정 (`m4-prelim.json` = M4 예비 타깃·arm 당 600초 × 1회(baseline·field-aware), `m6-axis1.json` = M6 타깃·arm 당 600초 × 5회(baseline·field-aware); 시간 예산) |
| `metrics.py` | 지표 수집기: R4 지표(valid ratio, exec/s, coverage, unique crash, 첫 crash 시간, baseline delta) → json/csv/md. [설명](metrics.md) |
| `coverage.py` | corpus 를 coverage 빌드로 재실행 → llvm-cov line/branch/function (MAC/RLC 파일 한정) |
| [`coverage-baseline.md`](coverage-baseline.md) | 2026-10-12 coverage 기준값 |

## 사용

```bash
./scripts/build.sh
./runner/selftest.sh
python3 runner/run.py --targets all --time 600                  # 모든 *_fuzzer(FA 포함), 타깃당 10분. 비교 실험은 experiment.py
python3 runner/run.py --targets rlc_um_data_sn6_fuzzer --time 60 --seed-dir /tmp/seeds
python3 runner/run.py --targets rlc_um_data_sn6_fuzzer rlc_am_status_sn12_fuzzer --runs 10000 --mode baseline  # 케이스 예산 (R4 '케이스 수')
python3 runner/experiment.py runner/experiments/m4-prelim.json --seed-dir /path/to/seeds --coverage  # baseline + field-aware 600초 × 1회 + coverage (두 arm 한 실험; --arms baseline 은 사전 점검용; 시드 위치 지정 필요, 아래 "시간 예산 실험")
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

케이스 수(`--runs` 예산, record `cases_total`, summary `cases`, metrics 의 exec/s 분자)는 libFuzzer 가 로그 끝에 찍는
`stat::number_of_executed_units` 로 센다. 하니스 카운터 `valid.inputs` 는 valid ratio 의 분모일 뿐 실행 수가 아니다:
입력 하나에 PDU 를 여러 개 넣는 하니스는 PDU 마다 `count_input()` 을 부를 수 있다. final stats 는 `r1_contract_probe`
10종(정상 종료와 finding 종류별)에서 모두 찍혔다. 아래 두 경우는 이전 방식 그대로 `parse_stats()` 가 읽은 실행 수
(final stats 가 있으면 그 마지막 값, 없으면 마지막 상태줄)와 `valid.inputs` 중 큰 값으로 추정하고, PDU 마다 세는
하니스라면 실제보다 크게 나온다.
- 로그에 final stats 가 없을 때: kill 된 segment, `-exit_on_item`, `--libfuzzer-arg` 로 준 `-print_final_stats=0` 등.
- `--libfuzzer-arg` 로 `-jobs`·`-workers`·`-fork`(0 이 아닌 값)를 줬을 때: segment 하나에 libFuzzer 프로세스가 여럿이라
  로그와 카운터 파일이 한 프로세스의 것이 아니다. 러너는 원래 segment 당 프로세스 하나를 전제로 한다.

이 추정값에는 따로 표시가 붙지 않는다: `wall_timeout` 은 러너가 종료 2 로 끝나고 `experiment.py` 가 실험을 실패 처리하지만,
그 run 폴더에 `metrics.py` 를 직접 돌리면 cases·exec/s 가 그대로 나온다. PDU 마다 세는 하니스의 그런 run 에서는
cases·exec/s 를 쓰지 말 것.
WSL2 처럼 리포트 도중 멈추는 환경에서는 `oracle/noise_baseline.py` 결과도 무의미하다 (known 크래시 비율·exec/s 를 `-` 로 표시).

시드 탐색 순서: `--seed-dir/<target>/` → `corpus/<layer>/<target>/` → `corpus/<layer>/`.

## 비교 실험의 공통 입력과 coverage

`experiment.py`는 논리적 타깃마다 시드를 한 번 복사해 고정하고 모든 arm·반복에 공유한다.
설정의 `seed_corpora`로 논리적 타깃별 경로를 지정하거나, `seed_dir/<logical>/`에 둔다.
기존 `seed_dir/<baseline binary>/`도 지원한다. 지정한 경로가 없으면 기본 corpus로 넘어가지 않고 실패한다.
시드 경로를 지정하지 않으면 baseline 바이너리의 기본 탐색 규칙(`corpus/<layer>/<target>/` → `corpus/<layer>/`, README·숨김 파일은
시드로 치지 않음; 후보마다 따로 보므로 README 만 있는 `corpus/<layer>/<target>/` 가 `corpus/<layer>/` 의 시드를 가리지 않는다)을 한 번 적용하고, 시드가 없으면 **실험은 실패한다**(`--allow-empty-seeds` 는 스모크 전용, 아래 절). 명시한 빈
디렉터리는 허용되며 stderr 경고와 `experiment.json` 의 `empty_seed_targets` 로 기록된다.
**명시 경로(`--seed-dir`/`seed_dir`/`seed_corpora`)는 필터 없이 그 디렉터리의 파일을 전부 복사한다** — README·`.gitkeep` 도 시드가 되므로
시드 디렉터리에는 시드 파일만 둘 것 (README/숨김 파일 제외는 기본 탐색에만 적용).

```json
{
  "name": "paired-rlc-am-status-sn12",
  "reps": 1,
  "budget": {"cases": 1000},
  "seed_corpora": {"rlc_am_status_sn12": "/absolute/path/to/rlc_am_status_sn12-seeds"},
  "coverage_targets": {"rlc_am_status_sn12": "rlc_am_status_sn12_fuzzer"},
  "arms": {
    "baseline": {"rlc_am_status_sn12": "rlc_am_status_sn12_fuzzer"},
    "field-aware": {"rlc_am_status_sn12": "rlc_am_status_sn12_fa_fuzzer"}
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

결정 필요(R4): 최종 coverage 재실행 바이너리와 대상 파일 범위. (타깃 병렬도는 D18 ③ 으로 4 고정, 아래 "시간 예산 실험")

## 시간 예산 실험 (m4-prelim / m6-axis1)

`m4-prelim.json` = 타깃 7개 × baseline·field-aware, 600초 × 1회. `m6-axis1.json` = 7개 × baseline·field-aware, 600초 × 5회
(출처: `eval/baseline-design.md`). D24(10-26): M4 = baseline 7 + field-aware 7 × 600초 × 1회 (D18 ⑧ 변경). RLC FA 연결(10-28) 후 두 arm 을 한 실험(같은 시드 snapshot·같은 머신)으로 실행한다. `--arms baseline` 은 FA 바이너리 없이 baseline 만 돌려 보는 사전 점검용이고, arm 을 따로 돌린 결과는 baseline delta 가 없어 M4 비교에 합치지 않는다.
예산은 타깃마다 따로 센다(`run.py` 가 타깃별 deadline, 크래시 후 재시작해도 deadline 까지 사용).

**실행 전 필수: 시드 위치.** D18 ④ 로 시드는 `corpus/<layer>/<기본 바이너리 이름>/`(1MB 이하)에 커밋하기로 결정됐고 커밋은 D22 목표 10-28 이다. JSON 의 `seed_dir` 는 `null`(기본 탐색 규칙 사용)이다. 시드를 못 찾으면
(`corpus/<layer>/…` 가 비어 있는 지금 main 이 그렇다) 실험은 조용히 빈 corpus 로 돌지 않고 preflight 에서 실패한다:
```bash
python3 runner/experiment.py runner/experiments/m4-prelim.json --seed-dir /path/to/seeds   # <dir>/<논리 id>/ 또는 <dir>/<기본 바이너리>/
python3 runner/experiment.py <exp.json> --allow-empty-seeds   # 스모크 테스트 전용 (빈 corpus 로 시작)
```
명시한 빈 디렉터리는 허용된다(의도적 빈 시드).

**seed 규칙.** rep k 의 `--seed` = `base_seed + seed_stride × k` (모든 arm 동일), 재시작 n 번째 segment 의 libFuzzer
`-seed` = rep seed + n. 기본 `seed_stride` 는 1,000,000 으로, 600초 MAC 캠페인의 재시작 수(~3,600)보다 훨씬 커서 rep 사이
seed 범위가 겹치지 않는다(재시작 수 ~3,600 은 R1 임시 MAC 하니스, known 크래시 skip OFF 로 잰 `oracle/noise-baseline.md` 값; 한 타깃의 segment 수가 stride 를 넘으면 실험 실패: segment n 은 seed+n 을 쓰므로 N 개 segment 는 seed+N-1 까지 닿고 N > stride 일 때만 다음 rep 와 겹침). **2026-10-23 이전에는 stride 가 1,000 이었다** — 그때의
기록은 MAC 재시작이 1,000 번을 넘으면 다음 rep 의 seed 와 겹칠 수 있었고, 같은 `base_seed`/rep 번호라도 새 규칙과 seed 값이 다르다.

**선택 키(값이 없으면 현재 동작 그대로).** 실험 JSON 에 `"parallel": N` 과 `"libfuzzer": {"timeout", "rss_limit_mb", "max_len",
"len_control"}` 를 줄 수 있다. 있는 키만 `run.py` 에 넘어가며 모든 arm·rep 에 **같은 플래그**로 전달된다(`--parallel N` CLI 가 우선; `0`/미지정이면 설정의 `parallel` 값, 설정에도 없으면 러너 기본값;
실제 동시 실행 수는 타깃 수로 제한되어 `run.json` 의 `parallel` 에 기록, 요청값은 `parallel_requested`). 같은 플래그가 **같은 엔진 설정을 보장하지는
않는다** — 아래 `len_control`.
**D18(10-26) 결정값.** `m4-prelim.json`·`m6-axis1.json` 은 `"parallel": 4`, `"libfuzzer": {"timeout": 5, "rss_limit_mb": 2048,
"max_len": 4096, "len_control": 100}` 을 명시한다(D18 ①③: `-len_control=100` 을 두 arm 에 명시, 병렬도 4 고정). timeout·rss_limit_mb·max_len 은 `run.py` 기본값과
같은 값이지만 기록·재현을 위해 일부러 명시한 것이다. 키를 빼면 `run.py` 기본값(병렬 = min(타깃 수, CPU/2), `-len_control` 미지정)이 쓰인다.
ASLR 상태는 값을 바꾸지 않고 `run.json` 의 `host.aslr` 에 기록만 한다(D18 ③, 아래 "기록").
`"arm_env": {"<arm>": {"OCUDU_MUTATE_FA_RATIO": "0"}}` 로 **arm 별 환경 변수**를 줄 수 있다(예: FA 바이너리를 `OCUDU_MUTATE_FA_RATIO=0` 으로 돌리는 `passthrough` arm).
`arms` 형식은 그대로이고, 해당 arm 의 run 에만 `run.py --env KEY=VALUE` 로 전달된다(`--env` 값이 상속된 env 를 덮어씀; sanitizer env 는 마지막에 적용되며 키 접두사가 달라 충돌하지 않음).
키는 바이너리가 실제로 읽는 **두 개만** 허용한다: `OCUDU_MUTATE_FA_RATIO`, `OCUDU_MUTATE_MAC_SCHEMA`. sanitizer env 는 계약으로 고정, `OCUDU_FUZZ_*` 는 러너 관리 또는 빌드 시점 값이고, 그 밖의 키(예: 오타 `OCUDU_MUTATE_FA_RATI0`)는 조용히 무시되어 바이너리 기본값으로 돌기 때문에 거부한다.
값은 비어 있지 않은 문자열(NUL·lone surrogate 불가)이어야 한다. `FA_RATIO` 는 부호·공백·앞자리 0 없는 정수 0..100(`0|[1-9][0-9]?|100`; 두 바이너리보다 엄격한 규칙 — MAC 은 `atoi`+clamp 라 `""`·`off` 를 0 으로 읽고, RLC 는 `strtol` 로 `[0,100]` 밖이나 뒤따르는 문자가 있으면 abort. 정규형만 받아 두 바이너리가 같게 읽는다), `MAC_SCHEMA` 는 존재하는 파일의 절대경로다. arm 이름은 `arms` 에 있어야 한다.
`--arms` 로 제외한 arm 의 env 도 검증은 하지만 적용하지 않는다. 위반하면 preflight 에서 실패한다(run 없음, `experiment.json` status failed).
**arm 이름 의미 검사**(`arm_env` 값은 `--arms` 로 제외한 arm 포함 모든 설정 arm 에 적용, 상속된 셸 값은 선택된 arm 에만 적용): `passthrough` arm 은 `arm_env.passthrough.OCUDU_MUTATE_FA_RATIO` 를 `"0"` 으로 **명시**해야 한다(없으면 바이너리 기본값 50 으로 돌면서 passthrough 로 분석됨). `field-aware` arm 의 유효 ratio(자기 `arm_env` 값, 없으면 상속된 셸 값 — `--arms` 로 field-aware 를 제외하면 상속값은 보지 않음)가 `"0"` 이면 거부한다(이름만 field-aware 인 passthrough 실행).
셸에서 상속된 `OCUDU_MUTATE_FA_RATIO`·`OCUDU_MUTATE_MAC_SCHEMA` 값이 위 값 규칙에 어긋나고 선택된 arm 이 `arm_env` 로 덮어쓰지 않으면 preflight 에서 거부한다(`run.py` 도 같은 값을 exit 2 로 거부).
`passthrough` arm 은 `field-aware` 처럼 바이너리가 전역 `LLVMFuzzerCustomMutator` 를 정의해야 한다. arm 끼리 env 가 다른 것은 의도이므로 동일 설정 검사(`parallel`·`libfuzzer`)에는 넣지 않는다.

**`len_control` 비대칭 (값은 D18 ① 로 100 확정).** `LLVMFuzzerCustomMutator` 를 가진 바이너리(FA arm)는 `-len_control` 을 명시하지 않으면
libFuzzer 가 기본값을 0 으로 바꾼다(로그: `INFO: found LLVMFuzzerCustomMutator … Disabling -len_control by default.`). baseline 은 100.
직접 관찰(상태 줄 `lim:` 값, 같은 시드, `-max_len=4096`, 이 컨테이너의 libFuzzer 18): FA 미지정·`-len_control=0` → `lim` 이 처음부터 4096 으로 고정,
FA `-len_control=100` 과 baseline 미지정 → `lim` 이 460, 468/476, 484 … 로 점진 증가. 이 INFO 줄은 `-len_control` 을 명시해도 계속 찍히므로
줄만으로 실제 값을 알 수 없다. libFuzzer 소스(FuzzerDriver.cpp)는 이 컨테이너에 없어 플래그 해석 순서는 **소스 미확인**(관찰만).
그래서 `libfuzzer.len_control` 없이 FA 바이너리를 포함하면 `experiment.json` 에 `engine_default_differs: ["len_control"]` 를 기록하고 경고를 출력한다. D18 설정은 `len_control: 100` 을 명시하므로 이 경고는 나오지 않는다.

**기록.** `experiment.json`: `budget`, `reps`, `seed_rule`, `parallel_requested`, `libfuzzer_requested`, `allow_empty_seeds`, `empty_seed_targets`, `engine_default_differs`,
실제 적용값 `effective`(첫 run 의 `run.json` 에서 읽음; 이후 run 이 다르면 실패)와 run 별 `parallel`·`libfuzzer`·`max_segments`.
`experiment.json` 에는 `arm_env`(검증된 설정), `inherited_runtime_env`(실험을 시작한 셸의 `OCUDU_MUTATE_*`; 비어 있지 않으면 stderr 경고 — 같은 키를 `arm_env` 로 주지 않은 arm 은 상속값으로 돈다)와 run 별 `runtime_env` 도 있다.
`run.json`: 실제 `parallel`(계산 후 기록 — 이전에는 요청값 0 만 남았다)·`parallel_requested`, `libfuzzer`{timeout, rss_limit_mb, max_len, extra_args},
`budget`{seconds, cases, time_cap_s} (케이스 예산이면 `seconds` 는 null 이고 7일 안전 상한만 `time_cap_s` 로 기록), `runtime_env`(아래 "빌드·호스트 조건 기록").

**빌드·호스트 조건 기록 (D18 ③⑨, #50·#51).** `build_info`·`host.aslr` 는 기존 `run.json` 필드에 넣고 새 최상위 키를 만들지 않는다. 런타임 env 기록 `runtime_env` 만 새 최상위 키다(아래).
- `build_info` (`scripts/build.sh` → `${BUILD_DIR}/harnesses/build_info.txt`, `key=value` 줄을 `load_build_info()` 가 그대로 옮김):
  `skip_known=ON|OFF` (`OCUDU_FUZZ_SKIP_KNOWN` 이 **정의돼 있으면** 값이 `0` 이어도 ON — `harness/mac/CMakeLists.txt` 의 `if(DEFINED ENV{…})` 와 같은 규칙),
  `skip_known_env=<빌드 때 본 원래 값>|unset`, `mac_schema_default=<MAC FA 바이너리(mac_ul_sch_pdu_fa_fuzzer)에 컴파일된 기본 스키마 절대경로>`,
  `schema_sha256.<파일명>=<sha256 전체>` (`schemas/*.json` 전부). 줄 생성은 `scripts/fa_build_info.sh` 의 `print_skip_known`·`print_schema_info`.
  캠페인은 두 arm 모두 `OCUDU_FUZZ_SKIP_KNOWN=1 ./scripts/build.sh` 로 빌드한다(D18 ⑨, R4 요청 #51). 이 줄이 없는 예전 빌드의 `run.json` 에는 `skip_known` 키가 없다.
- `host.aslr`: `{randomize_va_space: 0|1|2|null, addr_no_randomize: true|false|null}` — `/proc/sys/kernel/randomize_va_space` 값과, 러너 프로세스가
  `ADDR_NO_RANDOMIZE` personality(예: `setarch -R`)로 실행 중인지(`/proc/self/personality`; 타깃이 상속함). 읽지 못하면 `null`. 바꾸거나 강제하지 않는다.
- 스키마 해시는 **빌드 시점** 값이고 레이어마다 의미가 다르다.
  MAC FA 는 **시작할 때** `mac_schema_default`(또는 env `OCUDU_MUTATE_MAC_SCHEMA`)를 읽으므로, 빌드 후 파일이 바뀌거나 env 가 덮어쓰면 `run.json` 의 `schema_sha256.mac_ulsch_schema.json` 과 실제 사용 스키마가 달라질 수 있다.
  RLC FA 는 `schemas/rlc_pdu_schema.json` 을 **빌드 때** 생성 layout 헤더에 구워 넣는다(`harness/rlc/CMakeLists.txt` 의 `generate_layout.py`·`generate_status_layout.py` 규칙이 이 스키마에 DEPENDS). 따라서 `schema_sha256.rlc_pdu_schema.json` 이 컴파일된 layout 을 식별하며, RLC 에는 default 경로·런타임 override 줄이 없다.
- `runtime_env` (최상위): `{KEY: {"value": <문자열|null>, "source": "arm"|"inherited"|"unset"}}`, 키는 정렬. `value` 는 타깃이 실제로 받은 최종 env 값. `OCUDU_MUTATE_FA_RATIO`·`OCUDU_MUTATE_MAC_SCHEMA`(스키마 경로 override) 는 항상 넣고, 그 밖의 `OCUDU_MUTATE_*` 는 셸에서 상속돼 최종 env 에 있을 때만 `inherited` 로 넣는다(`--env`·`arm_env` 로는 줄 수 없으므로 셸 변수 오염을 보기 위한 기록). UTF-8 로 디코딩할 수 없는 상속값은 백슬래시 이스케이프 문자열(`\xff`)로 기록한다. `OCUDU_MUTATE_MAC_SCHEMA` 값이 있으면 항목에 그 파일의 `sha256`(읽지 못하면 null)도 넣는다 — 실제로 쓴 스키마 식별용(`build_info` 의 해시는 빌드 시점 값).
  `source`: `arm` = `run.py --env` 로 받은 값(실험의 `arm_env` 에서 왔거나, `run.py` 를 직접 쓸 때 준 `--env` 도 `arm` 으로 표기), `inherited` = 부모 환경에서 상속, `unset` = 없음. `unset` 의 `value` 는 null = 바이너리 기본값(FA ratio 50, MAC 스키마는 `build_info.mac_schema_default`).
  `OCUDU_FUZZ_SKIP_KNOWN` 은 빌드 시점 값이라 실행 때 설정해도 효과 없음(`build_info` 를 볼 것). `--env` 로도 줄 수 없다.
- `build_info`·`host.aslr` 는 `experiment.json`·`metrics.md` 에 따로 복사·표기하지 않는다(필요하면 `run.json` 을 볼 것). `runtime_env` 는 run 마다 `experiment.json` 의 `runs[]` 에 복사하지만 `metrics.md` 에는 표기하지 않는다.

**예상 소요 (계산값, 실측 아님).** 예산은 타깃당 600초이고 arm·rep 은 순차, arm 안의 타깃은 병렬이다. 병렬도 P 일 때 한 arm·rep 은
약 ⌈7/P⌉ × 10분(+ 종료 여유 최대 30초). R4 문서의 140분/700분은 타깃까지 순차(P=1)일 때 값이다.

| 실험 | P=1 (R4 문서 가정) | P=4 (D18 고정) | P=7 (CPU ≥14개 기본값) |
|---|---|---|---|
| M4 baseline 만 (사전 점검, `--arms baseline`) | 70분 | 20분 | 10분 |
| M4 두 arm (D24: baseline + FA) | 140분 | 40분 | 20분 |
| M6 7개 × 2 arm × 5회 | 700분 | 200분 | 100분 |

(coverage 재실행 시간 제외. 병렬 실행은 exec/s 에 영향을 주지만 D18 ③ 으로 병렬도는 4 로 고정되고, 같은 실험의 모든 arm·rep 은 동일 머신에서 돌린다(D22).)

## B안 타깃 이름·설정 동기화

`harness/common/targets.json`의 7개 논리 타깃 목록을 사용한다. `m4-prelim.json`·`m6-axis1.json`은 기본/FA 각각 7개를 지정한다. 논리 id와 기본 바이너리 이름은 기존 값(긴 이름)을 그대로 쓰고,
FA 이름은 `<기본 이름에서 _fuzzer 를 뺀 것>_fa_fuzzer` 이다 (예: `rlc_am_status_sn12_fa_fuzzer`, `mac_ul_sch_pdu_fa_fuzzer`).
예산·반복은 시간 예산 절(위)을 따른다.

```bash
python3 runner/experiment_configs.py --check  # 공통 목록과 두 설정이 같은지 검사
python3 runner/experiment_configs.py --write  # 목록 변경 시 "arms" 블록만 다시 씀 (예산·노트·형식 보존)
```

정식 하니스와 mutator가 아직 없으면 기본/FA 전체 실험의 사전 검사가 실패하는 것이 정상이다.
사전 검사는 `nm` 으로 `baseline` arm 바이너리에 `LLVMFuzzerCustomMutator` 정의가 없고(`T t W w` 모두 오염으로 봄) `field-aware`·`passthrough` arm 에는 전역 정의(`T`/`W`)가 있는지도 본다. 심볼이 없는(stripped) 바이너리는 검증할 수 없으므로 실험을 거부한다
(결과: `experiment.json` 의 `custom_mutator_checks`). ELF 가 아닌 파일(테스트 mock)은 검사를 건너뛰고 그렇게 기록한다.
`run.py --targets all`은 두 arm을 섞어 선택하므로 비교 실험에는 `experiment.py`의 arm별 목록을 쓴다.
기본/FA는 순차 실행하며 arm 안에서 동시에 실행할 타깃 수는 `--parallel`로 지정한다.
기본 바이너리 이름이 바뀌지 않으므로 기존 시드 폴더(`corpus/<layer>/<기본 이름>/`)·과거 run record 를 그대로 쓴다.
FA 바이너리의 시드는 #25 규칙대로 같은 논리 타깃의 시드 스냅샷을 공유한다.
