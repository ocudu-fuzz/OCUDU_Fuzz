# RLC 파서 하니스

주인: R3 · A-05 · OCUDU `dev@ef6f83ce1c` · 계약 v1.1

UM data, AM data, AM STATUS의 raw PDU 파서를 libFuzzer로 실행한다. 각 실행 파일이 SN 폭을 고정하므로 입력 앞에 selector를 붙이지 않는다.

| 타깃 | 소스 | SN |
|---|---|---|
| `rlc_um_data_sn6_fuzzer` | `rlc_um_data_fuzzer.cpp` | 6 |
| `rlc_um_data_sn12_fuzzer` | 동일 | 12 |
| `rlc_am_data_sn12_fuzzer` | `rlc_am_data_fuzzer.cpp` | 12 |
| `rlc_am_data_sn18_fuzzer` | 동일 | 18 |
| `rlc_am_status_sn12_fuzzer` | `rlc_am_status_fuzzer.cpp` | 12 |
| `rlc_am_status_sn18_fuzzer` | 동일 | 18 |

## 입력 처리와 H10

- 입력마다 새 byte buffer·header·STATUS 객체를 사용한다.
- 빈 입력과 잘린 입력도 원 파서에 전달한다.
- parser의 `bool` 결과 직후 `ocudu_fuzz::count_input(accepted)`를 한 번 호출한다.
- 버퍼 할당 실패는 `count_input(false)`를 한 번 호출한 뒤 반환한다.
- 파싱 거부는 정상 결과이며 항상 `return 0`을 유지한다.
- parser 안에서 중단된 입력은 판정 후 카운터까지 도달하지 못한다.
- 공통 helper로 logger를 초기화 시 끄고, sanitizer 출력은 유지한다.

`accepted`는 파서가 받아들였다는 뜻이며 TS 38.322 전체 규격 적합성을 의미하지 않는다. 러너가 설정하는 `OCUDU_FUZZ_STATS_FILE`에 H10 카운터를 기록한다. `observe()`는 해석된 값을 관찰 가능하게 유지하며 유효성 집계는 `count_input()`이 담당한다.

## 공통 빌드 연동

R1의 `scripts/build.sh`와 `harness/common`이 이 디렉터리를 자동 등록한다. 실행 파일은 `ocudu_fuzz_add_harness()`로 생성하고, include·지원 라이브러리·모드별 flags를 공통 정의에서 받는다. 이 디렉터리만 단독 configure하는 방식은 지원하지 않는다.

- `fuzz`: libFuzzer + ASan + UBSan(no-recover).
- `coverage`: source-based coverage 계측, ASan/UBSan 제외, libFuzzer는 corpus 재실행에 사용.
- STATUS의 `rlc_am_pdu.cpp`는 `r3_rlc_status_parser`에 직접 계측한다. 동일 심볼의 `ocudu_rlc`는 중복 링크하지 않는다.
- OCUDU 원본 및 R1 공통 파일을 수정하지 않는다.

## baseline과 field-aware 타깃

기존 6개 타깃은 libFuzzer 기본 변형을 쓰는 baseline이며 custom mutator를 포함하지 않는다. W4의 data FA 4개에 이어 STATUS SN12/18의 FA 2개를 추가했다. 같은 파서 wrapper를 쓰고 FA에만 data 또는 STATUS 변형 코어를 연결한다.

- 필드 변형은 SN·SO 경계와 SI 변경에 따른 헤더·payload 재배치를 포함한다.
- 공통 `ocudu_mutate::Rng`를 사용한다. `OCUDU_MUTATE_FA_RATIO`는 0~100이며 기본값은 50이다.
- 필드 경로를 선택해도 적용 불가이면 실제 `LLVMFuzzerMutate`를 한 번 호출한다. 100은 실제 적용률 100%를 의미하지 않는다.
- H10은 기존 파서 wrapper에서 유지한다. D21/H11의 공통 계측은 통합 대기이며 공식 `fallback_ratio` 완료를 주장하지 않는다.
- STATUS는 ACK/NACK·SO·range 경계, E1/E2/E3 구조 전환, NACK 목록 삽입·축소를 처리한다.
- `REQUIRE_FIELD_AWARE=ON`의 전체 7쌍 구성 조건을 충족한다. H11 공통 계측 인수는 별도 확인이 필요하다.
- 검증 결과와 범위는 [W4 보고](../../docs/roles/R3-rlc/W4-report.md)에 기록한다.
- STATUS의 실제 파서·sanitizer·러너 실행 결과는 [STATUS FA 보고](../../docs/roles/R3-rlc/STATUS-FA-report.md)에 기록한다.

PR #53의 시작 시드를 사용해 24개 H10 검사와 12개 data 실행을 재현할 수 있다. 출력 디렉터리는 새 경로여야 한다.

```sh
OCUDU_FUZZ_SKIP_KNOWN=1 JOBS=4 ./scripts/build.sh
python3 harness/rlc/check_data_fa.py --build-dir build/fuzz \
  --seed-dir corpus/rlc --output out/r3-data-fa-check
```

STATUS 시드 28개를 두 arm에서 재생하고 6개 실행을 검증하려면 다음 명령을 사용한다.

```sh
REQUIRE_FIELD_AWARE=ON OCUDU_FUZZ_SKIP_KNOWN=1 JOBS=4 ./scripts/build.sh
cmake --build build/fuzz --target r3_rlc_status_checks -j4
build/fuzz/ocudu_fuzz_rlc/r3_rlc_status_mutator_test
build/fuzz/ocudu_fuzz_rlc/r3_rlc_status_parser_test
python3 harness/rlc/check_status_fa.py --build-dir build/fuzz \
  --seed-dir corpus/rlc --output out/r3-status-check
```

## 재현 절차

Ubuntu 24.04, Clang/LLVM 18 기준이며 저장소 루트에서 실행한다.

```sh
git submodule update --init third_party/ocudu
./scripts/install_deps.sh
JOBS=4 ./scripts/build.sh
./runner/selftest.sh
python3 docs/roles/R3-rlc/check_schema.py
python3 harness/rlc/check_syntax.py --ocudu-source third_party/ocudu --compiler clang++-18
python3 harness/rlc/generate_seeds.py --output /tmp/r3-rlc-seeds-new
python3 harness/rlc/check_runtime.py --build-dir build/fuzz --seed-dir /tmp/r3-rlc-seeds-new --output out/r3-runtime-check
python3 runner/run.py --targets rlc_um_data_sn6_fuzzer rlc_um_data_sn12_fuzzer rlc_am_data_sn12_fuzzer rlc_am_data_sn18_fuzzer rlc_am_status_sn12_fuzzer rlc_am_status_sn18_fuzzer --runs 100000 --mode baseline --parallel 2 --seed-dir /tmp/r3-rlc-seeds-new --run-id r3-validation
BUILD_MODE=coverage JOBS=4 ./scripts/build.sh
python3 runner/coverage.py --run-dir out/runs/r3-validation
```

시드 생성 경로와 runtime 검사·runner 출력 경로는 매번 새 경로를 사용한다. 시드 64개는 합성 입력이며 원본 캡처나 발견된 crash가 아니다. `check_runtime.py`는 정상·빈 입력·잘린 입력의 실제 parser 결과와 입력당 H10 집계를 검사한다. 생성 파일의 SHA-256은 `manifest.json`에 기록한다.

원본 로그·실행 결과·coverage 데이터는 gitignore된 `out/`에 남긴다. 실행 환경, 검사 범위와 결과는 [리뷰 대응 검증 기록](../../docs/roles/R3-rlc/review-validation-2026-10-19.md)에 기록한다. 이 검증은 파서 하니스 범위이며 무선 장비 통신이나 상태를 유지하는 재조립 엔티티 검증을 포함하지 않는다.

[진입점·호출자](../../docs/roles/R3-rlc/entrypoints.md) · [TS 38.322 근거](../../docs/roles/R3-rlc/ts-38.322-notes.md) · [P5 적용 검토](../../docs/roles/R3-rlc/mutation-api-review.md)
