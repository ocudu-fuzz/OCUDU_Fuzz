# M6 축 1 본실험 실행 메모 (인프라, 2026-11-23)

**실험 기준 커밋: `2b940c2` — 재현축 본실험과 같은 커밋, 인프라 지정(11/23).** 결정 기록: origin/main `docs/decision-log.md`에 D38까지 축 1 기준 커밋 항목 없음(16:44 확인). 결과 분석은 하지 않았음(평가 몫).

본실험 = `runner/experiments/m6-axis1.json`(7개 논리 타깃 × baseline/field-aware × 5회 × 타깃·run당 600초, D18·D28) + `--coverage`(rep마다 corpus를 coverage 빌드에서 재생). rep마다 baseline → field-aware 순으로 번갈아 돌림(run.json `started_at`: B r0 16:52:25, FA r0 17:12:26 … B r4 19:32:34, FA r4 19:52:35 KST). run 하나(arm·rep) 안에서 7타깃을 병렬 4로 돌림.

## 실행 환경
- 공식 Docker 머신 (컨테이너 `ocudu_gnb`), 실행자 인프라. 호스트 i7-11700K 16 CPU(`lscpu`, run.json `host.cpus` 16), 커널 6.8.0-138-generic, clang 18.1.3 (`logs/build-fuzz.log` CXX compiler identification)
- ASLR: `randomize_va_space=2`, `addr_no_randomize=false` (강제하지 않음, D18 ③. run.json 10개 `host.aslr` 모두 같음)
- worktree `/root/wt-m6-axis1`(`2b940c2` detached)에서 빌드·실행함. OCUDU 서브모듈은 기본 체크아웃 `third_party/ocudu` symlink(ef6f83ce, clean), 커밋하지 않음

## 커밋
- `2b940c2c89fc2289b02e3a7122476ed083399797` (11/23 재현축 본실험과 같음). OCUDU: `ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d`
- 실행 시점 origin/main은 `a9d63d1`(#84·#82·#74·D38). `git diff --stat 2b940c2 a9d63d1 -- harness/mac harness/common harness/CMakeLists.txt harness/rlc/CMakeLists.txt harness/rlc/rlc_* harness/rlc/fuzz_support.h mutation schemas corpus runner oracle scripts third_party CMakeLists.txt` 출력 없음(16:44 확인). 바뀐 곳은 위 경로 밖인 `harness/rlc/am_rx_seq`·`am_tx_seq`·`um_rx_seq/diff`와 `eval/`·문서
- run.json `build_info.ocudu_fuzz_commit` = `2b940c2…` (run.json 10개 모두)

## 빌드 (같은 셸에서 fuzz → coverage 차례로)
- 빌드 직전 `declare -p OCUDU_FUZZ_SKIP_KNOWN OCUDU_MUTATE_FA_RATIO OCUDU_MUTATE_MAC_SCHEMA OCUDU_FUZZ_EXTRA_LAYERS` → 모두 not found (`logs/build-rc.log`)
- fuzz: `OCUDU_FUZZ_SKIP_KNOWN=1 REQUIRE_FIELD_AWARE=ON ./scripts/build.sh` (BUILD_DIR 기본 `build/fuzz`)
- coverage: `OCUDU_FUZZ_SKIP_KNOWN=1 REQUIRE_FIELD_AWARE=ON BUILD_MODE=coverage ./scripts/build.sh` (BUILD_DIR 기본 `build/coverage`). coverage 빌드도 skip-known ON으로 맞춤(fuzz 빌드와 같은 하니스 코드 경로)
- 시각: fuzz 16:45:34–16:47:55 KST rc=0, coverage 16:47:55–16:49:52 KST rc=0 (UTC 2026-11-23T07:45:34Z–2026-11-23T07:49:52Z)
- `build_info.txt` (두 빌드 공통): `ocudu_fuzz_commit=2b940c2…`, `assert_level=NONE`, `require_field_aware=ON`, `skip_known=ON`, `skip_known_env=1`, `extra_layers=`(빈 값); `build_mode` = `fuzz` / `coverage`
- skip-known ON 근거: `build.ninja`의 `-DOCUDU_FUZZ_SKIP_KNOWN` 3회(fuzz) / 3회(coverage), 빌드 로그 `known-crash skip` 1회 / 1회
- manifest: 두 빌드 모두 15행씩(7쌍 14개 + 실험에 쓰지 않는 `r1_contract_probe`), 빠진 이름 없음
- FA ON 근거: `nm --defined-only`에서 `LLVMFuzzerCustomMutator`가 `*_fa_fuzzer` 7개에만 있음(확인). experiment.json `custom_mutator_checks` 14개 ok
- fuzz 바이너리 sha256 (`logs/binaries.sha256`)

| 타깃 | baseline | field-aware |
|---|---|---|
| mac_ul_sch_pdu | `c5eee555e2c732ec…` | `b93d42cb9d09f488…` |
| rlc_um_data_sn6 | `4fdb76a80d39bde1…` | `fd22991d0f0e1a2f…` |
| rlc_um_data_sn12 | `6e03a72a928a8bb0…` | `a6e99450d6680083…` |
| rlc_am_data_sn12 | `d3b01738b2aea4e5…` | `c8507158a01d8854…` |
| rlc_am_data_sn18 | `47c473803be51398…` | `1368f643c743ec0b…` |
| rlc_am_status_sn12 | `42adacf58b43a3b1…` | `f77a06c579757c6e…` |
| rlc_am_status_sn18 | `e1aebaf1bd6b3e25…` | `6164d5bd5ab0cb41…` |

## 시드
- 기본 탐색 `corpus/<layer>/<baseline 바이너리 이름>/` (`seed_dir` null, `--seed-dir` 없음). 설정 파일 note의 "--seed-dir 필요"는 시드 커밋 전 문구라 따르지 않음(평가 11/23 확인)

| 논리 타깃 | 시드 수 | snapshot sha256 |
|---|---|---|
| mac_ul_sch | 13 | `de2df358845a9c7ff0baf2c822ddda485aea8dc224a4dd5a05b643842cf5fa36` |
| rlc_um_data_sn6 | 8 | `7ce730aa3570def67ecc550a321505f2a2301494b81ddacf004e5fcad4db898a` |
| rlc_um_data_sn12 | 9 | `e81cea9c035fe27ec21a9de4f75a6274928a1579d46a7136ab4736368bf4cb90` |
| rlc_am_data_sn12 | 9 | `7691da4c41709a327ed5961d2816fe23d44d3e9dc7c499fb2b4b3c83d61e4cc6` |
| rlc_am_data_sn18 | 10 | `59dd2388ea36b0c9e4546d3f49b17327e2cd4e1c34313db7d613aa006933da38` |
| rlc_am_status_sn12 | 14 | `7c2473db43eba48b72ba08b9ce7e31ef5cbdbc45611ce66343340c6e3d3aec8d` |
| rlc_am_status_sn18 | 14 | `e53eb54eb0608c4631240d219258815da93494b3bdb4f9ccb415a8ebd9969ecf` |

## arm별 FA 비율
| arm | 바이너리 | `OCUDU_MUTATE_FA_RATIO` (run.json `runtime_env`) |
|---|---|---|
| baseline | `*_fuzzer` 7개 | value null, source `unset` (mutator 없음) |
| field-aware | `*_fa_fuzzer` 7개 | value null, source `unset` → 바이너리 기본값 **50** (`runner/run.py:32-33`) |

- `m6-axis1.json`에 `arm_env` 없음. `OCUDU_MUTATE_MAC_SCHEMA`도 두 arm 모두 unset → `build_info.mac_schema_default`
- 실행 스크립트가 `env -u OCUDU_MUTATE_FA_RATIO -u OCUDU_MUTATE_MAC_SCHEMA`로 띄움. experiment.json `inherited_runtime_env` = `{}`
- fallback_ratio: 집계하지 않음 (D37)

## 시작·종료 시각과 호스트 부하
| 실험 | 시작–종료 (KST) | 실행 직전 부하 (컨테이너, 1분/5분/15분) | load 대기 |
|---|---|---|---|
| `exp/m6-axis1-20261123-075225` | 16:52:25–20:12:36, rc=0 | 1.80 / 6.07 / 3.94, 다른 퍼저·빌드 프로세스 0개 | 4번(9.05 → 6.17 → 3.99 → 2.63) |

- 실행 스크립트(`logs/run-axis1.sh`)가 시작 전 1분 load average가 2.0 아래로 내려가기를 30초 간격으로 기다림(최대 5분)
- 실행 중 인프라 담당이 컨테이너에서 빌드·퍼징·복사·해시 작업을 하지 않았고, 대기는 `axis1.done` 표지를 기다리는 명령 하나뿐이었음(시작 직전 `ps` 수는 `logs/axis1-rc.log`)

## config와 달라진 점
1. `runner/experiments/m6-axis1.json`(sha256 `6e8dd083…`)을 고치지 않고 그대로 돌림. 옵션은 `--coverage --out out/m6-axis1/exp`만 줌 (`--reps`·`--arms`·`--parallel`·`--seed-dir` 없음)
2. 연장 규칙(`eval/baseline-design.md` "10분 시점에도 coverage가 계속 오르는 타깃만 연장")은 적용하지 않음. 예산은 모든 타깃·run 600초 그대로
- rep별 seed 6000 + 1,000,000 × k (k = 0~4, 두 arm 같음). `effective`: parallel 4, timeout 5, rss 2048, max_len 4096, `-len_control=100`. `engine_default_differs` = []

## 정상 종료 확인 (분석 아님)
- 확인 항목 23개 중 모두 통과 (`logs/check-axis1.json`, 스크립트 `logs/axis1_check.py`)
- `status=completed`. run 10개(2 arm × 5회, run마다 7타깃) 모두 `runner_exit=0`, `coverage_exit=0`. rep마다 `results.jsonl`·`summary.json`·`run.json`·`coverage.json` 있음
- infra_error 0, segment 경고 0, `timing_valid=false` record 0, `empty_seed_targets` = []
- record class: `ok` 70. ok가 아닌 record 0개
- coverage.json 10개의 타깃 항목 70개(run 10 × 타깃 7) 모두 lines·branches·functions 값 있음, `errors` 없음. 재생 중 crash로 끊긴 chunk(`crashing_chunks`) 합계 0
- 타깃·arm·rep별 segment 수 (B = baseline, FA = field-aware, r = rep)

| 타깃 | B r0 | B r1 | B r2 | B r3 | B r4 | FA r0 | FA r1 | FA r2 | FA r3 | FA r4 |
|---|---|---|---|---|---|---|---|---|---|---|
| mac_ul_sch_pdu | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| rlc_um_data_sn6 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| rlc_um_data_sn12 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| rlc_am_data_sn12 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| rlc_am_data_sn18 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| rlc_am_status_sn12 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| rlc_am_status_sn18 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |

- `eval/cov_curve.py`(main `a9d63d1` 버전, #82 타깃 분리 반영)가 rc=0으로 돌고 타깃·arm·rep 70줄을 읽는지만 확인함(형식 확인). 출력 수치는 옮기지 않았고, 출력 파일은 수치가 있어 전달물에 넣지 않았음(공식 Docker 머신 `out/m6-axis1/logs/cov-curve.txt`에만 있음). worktree(`2b940c2`)의 `cov_curve.py`는 #82 전 버전이라 run마다 타깃을 합쳐 한 줄로 냄
- 크기: 51M, 파일 6,578개

## 폴더 구성
- `exp/m6-axis1-20261123-075225/`: baseline·field-aware rep0–4(run마다 7타깃의 segment 로그·corpus·artifacts, `results.jsonl`·`summary.json`·`run.json`·`coverage.json`, 타깃별 `.profdata`). artifacts 폴더 70개는 모두 비어 있음, seeds, experiment.json, metrics.{json,csv,md}
- `logs/`: build-rc.log(빌드 순서와 확인 출력), build-fuzz.log·build-cov.log, binaries.sha256, axis1-rc.log(load 대기·시작 전 기록·rc), axis1-exp.log(실험 출력), check-axis1.json(정상 종료 확인 결과), build.sh·run-axis1.sh·axis1_check.py(실행한 스크립트)
- 원본: 공식 Docker 머신 `/root/wt-m6-axis1/out/m6-axis1/` (컨테이너와 이 호스트 사본 `exp/` 파일 6,578개, `find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum` = `0d4043d3e3102ccf…` 양쪽 같음)
- 평가 전달: GitHub 초안 릴리스 `data-r4-m6-axis1-20261123`의 `r4-m6-axis1-20261123.zip`(sha256은 릴리스 본문). zip에는 이 메모, `logs/`, 실험 폴더 전체(segment 로그·corpus·`.profdata` 포함, 뺀 파일 없음)를 넣었음. 빈 artifacts 폴더는 zip에 항목으로 남지 않음
