# M6 재현축 본실험 실행 메모 (인프라, 2026-11-23)

**실험 기준 커밋: main `2b940c2` — 기준 커밋 결정 기록 전, 평가 11/23 제안(Notion `팀원 간 요청 사항` 11/23 토글 3번)대로 main으로 돌림.** 결정 기록 확인: 11/23 회의록 없음(11:53), origin/main `docs/decision-log.md`에 D38까지 기준 커밋 항목 없음, #82 머지 뒤 `eval/repro-axis-design.md` §2는 아직 "main `f74d43b`로 고정", 83행 "남은 선행 조건: … 실험 기준 커밋 결정"(16:04 확인). 결과 분석은 하지 않았음(평가 몫).

본실험 = `runner/experiments/m6-repro-mac.json`(D34: 3 arm × 20회 × 120초). 조건 A = 기본 시드 13개, 조건 B = Long BSR 시드 2개(`long_bsr_lcid62_f0_l2.bin`, `long_trunc_bsr_lcid60_f0_l1.bin`)를 뺀 11개 (`eval/repro-axis-design.md` §4). A와 B는 차례로 돌림(동시 실행 없음).

## 실행 환경
- 공식 Docker 머신 (컨테이너 `ocudu_gnb`), 실행자 인프라. 호스트 i7-11700K 16 CPU, 커널 6.8.0-138-generic, clang 18.1.3
- ASLR: `randomize_va_space=2`, `addr_no_randomize=false` (강제하지 않음, D18 ③. run.json `host.aslr`에도 있음)
- worktree `/root/wt-m6-repro-main`(main detached)에서 빌드·실행함. OCUDU 서브모듈은 기본 체크아웃 `third_party/ocudu` symlink(ef6f83ce, clean), 커밋하지 않음

## 커밋
- main `2b940c2c89fc2289b02e3a7122476ed083399797`. f74d43b 이후 바뀐 커밋 목록은 `git log f74d43b..2b940c2`(#70·#75·#68·#71·#69·#78·#79·#80·#81)
- OCUDU: `ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d`
- 11:53(S0 확인) 이후 16:04 확인 사이에 origin/main이 `a9d63d1`로 바뀜(마지막 커밋 시각 15:08 KST, #84 RLC AM RX/TX 시퀀스 하니스·차등 오라클, #82 eval 문서·`cov_curve.py`, #74 계약 문서, decision-log D38). `git diff --stat 2b940c2 a9d63d1 -- harness/mac harness/common harness/CMakeLists.txt mutation schemas corpus/mac runner oracle scripts third_party CMakeLists.txt` 출력 없음(바뀐 곳은 위 경로 밖인 `harness/rlc/` 아래 `am_rx_seq`·`am_tx_seq`(seeds 포함)·`um_rx_seq/diff`와 `eval/`·문서). 이 실험은 `2b940c2` 빌드 그대로 씀
- run.json `build_info.ocudu_fuzz_commit` = `2b940c2…` (조건 A·B run.json 120개 모두)

## 빌드
- 명령: `cd /root/wt-m6-repro-main && env -u OCUDU_FUZZ_SKIP_KNOWN REQUIRE_FIELD_AWARE=ON ./scripts/build.sh` (BUILD_DIR 기본값 `build/fuzz`, EXTRA_LAYERS 없음)
- 시각: 11:53:54–11:56:13 KST (02:53:54–02:56:13 UTC), rc=0
- 빌드 직전, 같은 셸에서 확인: `declare -p OCUDU_FUZZ_SKIP_KNOWN` → not found
- skip-known OFF 근거
  - `logs/build.log`에 `known-crash skip` 0회
  - `build/fuzz/build.ninja`에 `-DOCUDU_FUZZ_SKIP_KNOWN` 0회
  - `build_info.txt`: `skip_known=OFF`, `skip_known_env=unset` → run.json `build_info.skip_known` 120개 모두 `OFF`
- FA ON 근거: `build_info.txt` `require_field_aware=ON`. `nm`: `mac_ul_sch_pdu_fa_fuzzer`에만 `T LLVMFuzzerCustomMutator`. experiment.json `custom_mutator_checks` 두 바이너리 ok
- 바이너리 sha256 (11/23 조건 B 파일럿 빌드와 값이 다름. [추론] 빌드 경로(worktree)가 달라서)
  - `mac_ul_sch_pdu_fuzzer`: `c767953b80c042284850132813ae16932a9e848c65bb618e1f7eb568e0b67b95`
  - `mac_ul_sch_pdu_fa_fuzzer`: `50ceef10ca6adcf95e60b48645a9d3bcf48d7b3420bdaa1d2e9b431eb1c8183a`

## 시드
- 조건 A: 기본 탐색 `corpus/mac/mac_ul_sch_pdu_fuzzer/` 13개 (`--seed-dir` 없음). snapshot sha256 `de2df358845a9c7ff0baf2c822ddda485aea8dc224a4dd5a05b643842cf5fa36`
- 조건 B: `out/m6-main/seeds_nolbsr/mac_ul_sch_pdu_fuzzer/` = 기본 시드 복사 후 위 2개 삭제 → 11개. snapshot sha256 `3c04aaa1313f5d15f726f30851a8131b15044282bd495d5a36233d982bc574d7`
- `--seed-dir`는 `<폴더>/<논리 타깃>/` 또는 `<폴더>/<baseline 바이너리 이름>/`만 받음(`runner/experiment.py:285-289`). 설계 문서 §4의 평평한 폴더 예시는 오류가 나서 하위 폴더를 둠

## arm별 FA 비율
| arm | 바이너리 | `OCUDU_MUTATE_FA_RATIO` (run.json `runtime_env`) |
|---|---|---|
| baseline | `mac_ul_sch_pdu_fuzzer` | value null, source `unset` (mutator 없음) |
| field-aware | `mac_ul_sch_pdu_fa_fuzzer` | **50**, source `arm` |
| passthrough | `mac_ul_sch_pdu_fa_fuzzer` | **0**, source `arm` |

- 설정 파일 `arm_env` 그대로. experiment.json `inherited_runtime_env` = `{}`(조건 A) / `{}`(조건 B) (셸에서 상속된 `OCUDU_MUTATE_*` 없음)
- fallback_ratio: 집계하지 않음 (D37)

## 시작·종료 시각과 호스트 부하
| 조건 | 폴더 | 시작–종료 (KST) | 실행 직전 부하 (컨테이너, 1분/5분/15분) | load 대기 |
|---|---|---|---|---|
| A | `condA/m6-repro-mac-20261123-025856` | 11:58:56–13:58:04, rc=0 | 1.48 / 4.08 / 3.09, 다른 퍼저·빌드 프로세스 0개 | 5번(11.04 → 7.29 → 4.69 → 3.12 → 2.21) |
| B | `condB/m6-repro-mac-20261123-045910` | 13:59:10–15:58:18, rc=0 | 0.40 / 0.64 / 0.78, 다른 퍼저·빌드 프로세스 0개 | 없음(바로 시작) |

- 실행 스크립트(`logs/run-cond.sh`)가 시작 전에 1분 load average가 2.0 아래로 내려가기를 30초 간격으로 기다림(최대 5분). 11/16·11/23 파일럿이 빌드 직후 load 12~13에서 시작한 것과 다름
- 실행 중 인프라 담당이 컨테이너에서 다른 빌드·퍼징을 띄우지 않음(근거: 시작 직전 `ps` 0개는 `cond{A,B}-rc.log`. 실행 중 확인 스크립트 시험은 조건 A 시작 전 load 대기 중(02:57Z)에 돌림. 조건 B 실행 중 실수로 띄운 bash 대기 루프(파일 존재 확인, 120초 sleep) 1개는 곧바로 지움)

## config와 달라진 점
1. `runner/experiments/m6-repro-mac.json`(sha256 `4f406264…`)을 고치지 않고 그대로 돌림. 옵션은 조건 A `--out out/m6-main/condA`, 조건 B `--seed-dir out/m6-main/seeds_nolbsr --out out/m6-main/condB`만 줌 (`--reps`·`--arms`·`--coverage`·`--parallel` 없음)
2. coverage 재생은 하지 않음 (config에 없음)
- rep별 seed 8000 + 1,000,000 × k (k = 0~19, 모든 arm 같음). `effective`: parallel 1, timeout 5, rss 2048, max_len 4096, `-len_control=100`. `engine_default_differs` = []

## 정상 종료 확인 (분석 아님)
- 조건 A: 확인 항목 17개 중 모두 통과 (`logs/check-condA.json`, 스크립트 `logs/cond_check.py`)
  - `status=completed`. run 60개(3 arm × 20회) 모두 `runner_exit=0`, rep마다 `results.jsonl`·`summary.json`·`run.json` 있음
  - infra_error 0, segment 경고 0, `timing_valid=false` record 0, `empty_seed_targets` = []
  - segment class: `sanitizer` 56186. 모든 finding이 known으로 분류됨. known record 수(MAC-LBSR-A · MAC-LBSR-B): baseline A 5644 · B 12964, field-aware A 7749 · B 11211, passthrough A 5309 · B 13309
  - 크기: 919M, 파일 177,359개
- 조건 B: 확인 항목 17개 중 모두 통과 (`logs/check-condB.json`, 스크립트 `logs/cond_check.py`)
  - `status=completed`. run 60개(3 arm × 20회) 모두 `runner_exit=0`, rep마다 `results.jsonl`·`summary.json`·`run.json` 있음
  - infra_error 0, segment 경고 0, `timing_valid=false` record 0, `empty_seed_targets` = []
  - segment class: `sanitizer` 56537. 모든 finding이 known으로 분류됨. known record 수(MAC-LBSR-A · MAC-LBSR-B): baseline A 5624 · B 13124, field-aware A 7165 · B 11804, passthrough A 5522 · B 13298
  - 크기: 938M, 파일 180,974개
- arm·rep별 segment 수

| rep | A baseline | A field-aware | A passthrough | B baseline | B field-aware | B passthrough |
|---|---|---|---|---|---|---|
| 0 | 925 | 942 | 941 | 940 | 954 | 940 |
| 1 | 932 | 947 | 938 | 902 | 969 | 900 |
| 2 | 919 | 943 | 926 | 923 | 950 | 962 |
| 3 | 936 | 944 | 836 | 828 | 937 | 966 |
| 4 | 941 | 942 | 939 | 960 | 965 | 957 |
| 5 | 883 | 934 | 930 | 961 | 975 | 962 |
| 6 | 876 | 930 | 942 | 955 | 967 | 958 |
| 7 | 936 | 954 | 927 | 940 | 968 | 964 |
| 8 | 928 | 950 | 936 | 945 | 937 | 956 |
| 9 | 916 | 956 | 912 | 966 | 912 | 960 |
| 10 | 935 | 948 | 910 | 950 | 946 | 968 |
| 11 | 904 | 917 | 880 | 957 | 975 | 957 |
| 12 | 929 | 945 | 939 | 948 | 973 | 889 |
| 13 | 935 | 936 | 937 | 958 | 936 | 900 |
| 14 | 942 | 953 | 952 | 943 | 931 | 929 |
| 15 | 951 | 976 | 959 | 931 | 956 | 943 |
| 16 | 951 | 973 | 958 | 944 | 892 | 947 |
| 17 | 958 | 980 | 956 | 918 | 912 | 946 |
| 18 | 961 | 952 | 933 | 935 | 963 | 941 |
| 19 | 950 | 938 | 967 | 944 | 951 | 875 |

- skip-known OFF 빌드라 segment가 모두 crash(class `sanitizer`)로 끝남. known = MAC-LBSR-A `df71831b104c7692`, MAC-LBSR-B `4ba2809eae0703c8` (`runner_exit=0` = 신규 후보 없음)
- `eval/repro_analysis.py <exp 폴더> --budget-s 120`이 두 조건 모두 rc=0으로 돌고 run 60개를 읽는지만 확인함(형식 확인). 출력 수치는 옮기지 않았음(분석은 평가). 출력 파일은 수치가 있어 전달물에 넣지 않았고 공식 Docker 머신 `out/m6-main/logs/repro-analysis-cond{A,B}.txt`에만 있음. 컨테이너에 scipy가 없어 p값 줄이 n/a로 나옴([추론] n/a 원인, `import scipy` → ModuleNotFoundError). 전달 zip을 풀어 같은 스크립트로 조건 A·B 각각 돌린 출력이 컨테이너 출력과 같음(경로가 든 첫 줄 제외, `cmp`)

## 폴더 구성
- `condA/m6-repro-mac-20261123-025856/`, `condB/m6-repro-mac-20261123-045910/`: baseline·field-aware·passthrough rep0–19, seeds, experiment.json, metrics.{json,csv,md}
- `logs/`: build.log·build-rc.log(빌드와 확인 출력), cond{A,B}-rc.log(load 대기·시작 전 기록·rc), cond{A,B}-exp.log(실험 출력), check-cond{A,B}.json(정상 종료 확인 결과), build.sh·run-cond.sh·cond_check.py(실행한 스크립트)
- 원본: 공식 Docker 머신 `/root/wt-m6-repro-main/out/m6-main/` (조건 A 파일 177,359개·sha256 목록 해시 `970f08fd…`, 조건 B 파일 180,974개·`f17ebc54…`, 컨테이너와 호스트 사본 일치함. 이 메모와 logs/는 복사 후 추가함)
- 평가 전달: GitHub 초안 릴리스 `data-r4-m6-repro-main-20261123`의 `r4-m6-repro-main-20261123.zip`(sha256은 릴리스 본문). zip에는 이 메모, `logs/`, 실험 단위 파일(experiment.json·metrics.*·seeds), run별 `results.jsonl`·`summary.json`·`run.json`, 조건 B 파일럿 전체를 넣었음. segment 로그·artifacts·corpus는 공식 Docker 머신 원본과 이 호스트 사본에만 있음
