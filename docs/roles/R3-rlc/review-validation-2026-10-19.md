# R3 RLC — PR #12 리뷰 대응 및 실행 검증

- 검증일: 2026-10-19 (Australia/Sydney)임.
- 최신 main `fbe2c2f`를 R3 브랜치에 반영함.
- 실행 검증 대상 코드는 `26a292472175bf6e035f6a98bda6930d0ece32e3`임.
- OCUDU는 `ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d`로 고정하고 원본 무변경 확인함.

## 1. 수정 내용

| 리뷰 항목 | 반영 내용 | 결과 |
|---|---|---|
| H10 집계 누락 | 세 parser wrapper에 판정 직후 `count_input(accepted)`를 입력당 한 번 호출함 | 정상·빈·잘린 입력 18개 검사 통과함 |
| 버퍼 생성 실패 | `count_input(false)` 후 반환하도록 처리함 | 코드 경로 확인함; 실제 메모리 할당 실패 강제 주입은 미수행임 |
| 공통 빌드 연결 | `ocudu_fuzz_add_harness()`와 공통 include·지원 라이브러리 사용함 | 6개 실행 파일 빌드·링크 통과함 |
| coverage 모드 | wrapper와 STATUS 본체의 sanitizer 하드코딩을 제거하고 모드별 공통 flags 적용함 | fuzz/coverage 각각 compile 7개·link 6개 명령 확인함 |
| 이름 규칙 | 기본 6개 `*_fuzzer` 이름 유지함 | custom mutator 연결 시 별도 `*_fa_fuzzer`를 만드는 계약 반영함 |

- 현재 하니스는 libFuzzer 기본 바이트 mutation을 사용하는 baseline임.
- 이름만 다른 FA 타깃은 추가하지 않음.
- 공통 mutation 엔진·RLC resolver·FA 타깃의 실제 구현 및 연결은 후속 범위임.
- P4 v1.1 채택과 P5 API 문서 병합 상태는 최신 main 기준으로 반영함.
- 직접 수정한 파일은 R3 담당 경로에 한정함.

## 2. 검증 환경과 검사 결과

| 항목 | 환경 또는 결과 |
|---|---|
| 실행 환경 | Docker Desktop의 Ubuntu 24.04, Linux aarch64, kernel 6.10.14-linuxkit임 |
| 컴파일러 | Ubuntu Clang/LLVM 18.1.3, CMake 3.28.3, Ninja임 |
| 공통 설정 | RelWithDebInfo, ASSERT_LEVEL=NONE, 빌드 JOBS=4임 |
| fuzz 빌드 | libFuzzer + ASan + UBSan(no-recover), 6/6 타깃 링크 성공함 |
| coverage 빌드 | profile-instr-generate + coverage-mapping, ASan/UBSan 제외 확인함 |
| 스키마 | 6/6 tests 통과함 |
| C++ 문법 | 6개 profile + STATUS 본체, 7/7 통과함 |
| 시드 | 합성 64개, 6개 타깃, 빈 입력 6개 포함함 |
| H10 회귀 검사 | 정상·빈·잘린 입력 3종 × 6개 타깃, 18/18 통과함 |
| 공통 러너 selftest | 종료코드·sanitizer 분류 10/10 통과함 |
| 반복 실행 | 타깃당 100,000회, 합계 600,000회 수행함 |
| 실행 결과 | 6개 타깃 모두 exit 0, finding 0, infra error 0, warning 0임 |
| coverage 재실행 | 6개 타깃 모두 완료하고 오류·중단 chunk 0 확인함 |

- `check_runtime.py`가 각 실행의 libFuzzer callback 수와 16-byte H10 카운터를 비교함.
- 이 환경에서는 LSan의 동일 입력 재검사를 포함하여 고정 파일당 2회 호출됨.
- 정상 입력은 2회 모두 accepted, 빈 입력·잘린 입력은 2회 모두 rejected로 집계됨.
- 빈 파일은 corpus 디렉터리 실행에서 생략될 수 있어 고정 파일 모드로 별도 검사함.
- 반복 실행은 `--runs 100000 --seed 1 --max-len 4096 --parallel 2 --mode baseline` 조건임.
- sanitizer 설정은 공통 `oracle/sanitizer.env`를 그대로 적용함.

## 3. 타깃별 실행·coverage 결과

| 타깃 | H10 입력 수 | valid ratio | line | branch | function | finding |
|---|---:|---:|---:|---:|---:|---:|
| `rlc_um_data_sn6_fuzzer` | 100,000 | 63.72% | 30.23% | 47.37% | 2/5 | 0 |
| `rlc_um_data_sn12_fuzzer` | 100,000 | 54.27% | 41.86% | 71.05% | 2/5 | 0 |
| `rlc_am_data_sn12_fuzzer` | 100,000 | 74.70% | 27.21% | 46.67% | 2/11 | 0 |
| `rlc_am_data_sn18_fuzzer` | 100,000 | 46.10% | 33.09% | 60.00% | 2/11 | 0 |
| `rlc_am_status_sn12_fuzzer` | 100,000 | 37.73% | 33.21% | 42.75% | 10/25 | 0 |
| `rlc_am_status_sn18_fuzzer` | 100,000 | 51.39% | 33.78% | 42.75% | 10/25 | 0 |

- coverage는 반복 실행이 만든 corpus를 별도 coverage 바이너리로 재실행하여 측정함.
- 범위는 해당 바이너리에 연결된 OCUDU `lib/rlc/` 파일이며 libFuzzer의 `cov` 값과 구분함.
- valid ratio는 해당 seed·예산의 파서 수용 비율이며 표준 적합률이나 FA 성능 개선 수치가 아님.
- 100,000회씩의 smoke 검증 결과이며 장시간 캠페인 또는 취약점 부재를 보증하지 않음.
- arm64 컨테이너에서 검증했으며 x86_64 실행은 미수행임.

## 4. 재현 명령과 증거 위치

- [하니스 README](../../../harness/rlc/README.md)에 설치·빌드·실행·coverage 재현 명령 기록함.
- [H10 실행 검사](../../../harness/rlc/check_runtime.py)에 기대 입력과 검사 조건 구현함.
- 로컬 `out/r3-review-validation/`에 설치·빌드·문법·H10·selftest·플래그 확인 로그 보존함.
- 로컬 `out/runs/r3-pr12-20261019/`에 run.json·results.jsonl·summary.json·coverage.json·HTML 보고서·타깃별 corpus/log 보존함.
- 생성 시드는 컨테이너 `/tmp/r3-pr12-seeds`에 보존하고 manifest를 검증 로그 폴더에 복사함.
- 원본 로그·빌드 산출물·대량 corpus는 저장소에 커밋하지 않음.
- 실행 코드 검증 후 추가하는 문서·검사 스크립트 커밋은 파서 실행 소스를 변경하지 않음.
