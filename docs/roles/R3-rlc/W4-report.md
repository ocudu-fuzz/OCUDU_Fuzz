# R3 · W4 RLC 번호·분할 정보 변형과 FA 연결

- 2026-10-28 기준 W4 data 범위의 구현·하니스 연결·Docker 실행 검증을 완료함.
- UM 6/12 bit와 AM data 12/18 bit의 번호·분할 정보를 바꾸는 코드를 구현함.
- 기존 baseline 4종과 같은 파서를 사용하는 FA 4종을 연결함.
- STATUS FA 2종의 후속 구현·검증은 [STATUS FA 보고](STATUS-FA-report.md)에 기록함.
- 공통 H11 계측 통합이 남아 있으므로 공식 전체 실험 준비 완료로 표시하지 않음.
- R3 파일만 수정했으며 R1 러너·R2 공통 엔진·MAC·R4 평가 코드는 수정하지 않음.

| 구분 | 수행 내용 | 결과 |
|---|---|---|
| 번호 변경 | SN과 SO를 표현 가능한 경계값으로 변경함 | 독립 바이트 예제 검사 통과함 |
| 분할 정보 변경 | SI 변경에 맞춰 SN·SO 공간과 payload 위치를 조정함 | 4개 profile의 64개 SI 전이 검사 통과함 |
| 코어 보완 | 같은 값 기록의 no-op 판정과 예약 비트 보존을 수정함 | ASan·UBSan 10개 검사 그룹 통과함 |
| 공통 RNG 사용 | 별도 난수 구현을 공통 splitmix64 RNG로 교체함 | 같은 입력·seed의 코어 재현 검사 통과함 |
| 퍼저 연결 | data FA 4종에 custom mutator를 등록함 | fuzz·coverage 빌드 및 링크 성공함 |
| 실제 파서 확인 | baseline·FA의 정상·빈 입력·잘린 입력을 재생함 | H10 판정 24/24건 통과함 |
| 실행 확인 | 같은 시드로 baseline·FA50·FA100을 각각 실행함 | 12개 실행·총 120,000회에서 오류 없이 종료함 |
| 공통 계측 | 공식 fallback 지표와 D21 호출 위치를 대조함 | H11 통합 대기임 |
| STATUS 확장 | E 비트·NACK 체인 편집을 data와 분리함 | 별도 STATUS 변경에서 구현·검증함 |

## 적용한 설정과 필드

| 설정 | baseline | 추가한 FA |
|---|---|---|
| UM / SN 6 bit | `rlc_um_data_sn6_fuzzer` | `rlc_um_data_sn6_fa_fuzzer` |
| UM / SN 12 bit | `rlc_um_data_sn12_fuzzer` | `rlc_um_data_sn12_fa_fuzzer` |
| AM data / SN 12 bit | `rlc_am_data_sn12_fuzzer` | `rlc_am_data_sn12_fa_fuzzer` |
| AM data / SN 18 bit | `rlc_am_data_sn18_fuzzer` | `rlc_am_data_sn18_fa_fuzzer` |

- SN은 데이터의 순서를 식별하는 번호임.
- SO는 분할된 조각이 원래 데이터에서 시작하는 위치임.
- SI는 전체 데이터·첫 조각·마지막 조각·중간 조각을 구분하는 정보임.
- SI를 바꾸면 필요한 SN·SO 공간도 달라지므로 헤더 크기와 payload 위치를 함께 조정함.
- SN은 0·1·최댓값-1·최댓값을 선택함.
- SO는 0·1·255·256·65534·65535를 선택함.
- 새 SN이 필요한 경우 0으로, 새 SO가 필요한 경우 1로 초기화함.
- 기존 SN·SO·D/C·P와 payload는 해당 필드가 유지되는 전이에서 보존함.
- 전후 배치에서 모두 예약 비트인 위치는 기존 값을 보존함.
- SN이 예약 비트로 바뀌는 위치는 0으로 초기화하고 예약 비트를 새 SN 값으로 재사용하지 않음.
- 현재 값과 같은 값으로 바꾸는 경우 적용 성공으로 집계하지 않음.
- 용량이 부족한 구조 변경은 중간 변경 없이 원본을 유지함.

## 코드 구성과 연결

| 파일 | 수행하는 일 |
|---|---|
| `mutation/rlc/field_mutator.cpp` | 필드 위치 해석·SN/SO 기록·SI 구조 변경·적용 결과를 처리함 |
| `mutation/rlc/generate_layout.py` | 기존 schema adapter 검증을 재사용해 data 배치 표를 생성함 |
| `harness/rlc/rlc_field_mutator.cpp` | libFuzzer callback과 RLC 코어를 연결하고 실제 기본 변형을 호출함 |
| `harness/rlc/CMakeLists.txt` | 기존 공통 helper로 FA 4종을 등록하고 코어를 계측 빌드함 |
| `mutation/rlc/tests/` | 독립 wire 예제·구조 전이·메모리 범위·생성기·어댑터를 검사함 |
| `harness/rlc/check_data_fa.py` | 동일 시드 확인·H10 24건·baseline/FA 12개 실행을 재현함 |

```cpp
ocudu_mutate::Rng rng(seed);
if (rng.below(100) >= ratio) return LLVMFuzzerMutate(data, size, max_size);
constexpr auto selected = static_cast<r3_rlc::profile>(R3_RLC_PROFILE);
const auto result = r3_rlc::mutate(data, size, max_size, selected, rng);
return result.use_byte_fallback ? LLVMFuzzerMutate(data, result.size, max_size) : result.size;
```

- 공통 RNG로 RLC 필드 변형과 기본 바이트 변형 중 하나를 선택함.
- `OCUDU_MUTATE_FA_RATIO` 기본값은 50이며 0~100을 허용함.
- 100은 필드 변형 경로 선택 비율이며 실제 필드 적용률 100%를 뜻하지 않음.
- 선택한 RLC 연산을 적용할 수 없으면 실제 `LLVMFuzzerMutate`를 한 번 호출함.
- 0용량에서는 버퍼와 기본 변형 함수를 호출하지 않고 0을 반환함.
- baseline에는 custom mutator를 연결하지 않으며 두 arm의 파서 소스와 입력 형식은 동일함.
- 공통 RNG를 재사용하는 RLC 확장 어댑터이며 기존 공통 `mutate()` 내부 통합을 완료한 것으로 간주하지 않음.
- 생성한 배치 표를 사용하며 공통 runtime JSON 로더를 새로 복제하지 않음.

## Docker 검증 결과

- 환경은 Ubuntu 24.04·Linux aarch64·Clang/LLVM 18.1.3임.
- OCUDU는 `ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d`로 고정함.
- 실행 소스는 `cfc814d`이며 최신 main `fe34939`에 R3 코어 보완·배선을 반영한 상태임.
- 기존 작업 디렉터리와 빌드 결과를 보존하고 Docker의 별도 소스·빌드 경로에서 검사함.
- 시드는 PR #53의 `c6aadb7`에 있는 동일 바이트를 사용함.

| 검사 | 결과 |
|---|---|
| Python 생성기·schema adapter | 20/20 통과함 |
| C++ 코어 ASan·UBSan, no-recover | 10개 그룹 통과함 |
| 독립 layout / SI 전이 | 16개 / 64개를 확인함 |
| D/C·P 조합, 예약 비트, SO255/256, no-op, 용량·잘린 입력 | 통과함 |
| 어댑터 4개 profile × 비율 0/50/100 | 12/12 통과함 |
| 어댑터 기본 비율 / 잘못된 비율 | 4/4 기본값 검사 및 24/24 거부 검사 통과함 |
| 실제 baseline·FA 정상/빈/잘린 입력 및 H10 | 24/24 통과함 |
| baseline·FA50·FA100 각 10,000회 | 4개 profile × 3개 arm = 120,000회 통과함 |
| fuzz 빌드 | libFuzzer·ASan·UBSan으로 전체 등록 하니스 빌드 성공함 |
| coverage 빌드 | RLC baseline 6종·data FA 4종 빌드 성공함 |
| coverage 실행 | data baseline·FA 8종 각 1,000회 실행과 llvm-cov 추출 성공함 |
| coverage 연결 | 원 파서 코드와 FA 코어에 실행된 소스 라인이 있음을 확인함 |

- smoke 실행은 두 arm 모두 `-len_control=100 -max_len=4096 -timeout=5 -rss_limit_mb=2048 -seed=1`을 사용함.
- 각 arm은 같은 시작 corpus를 새 디렉터리로 복사하며 앞선 arm이 만든 입력을 다음 arm에 넘기지 않음.
- 한 번에 한 arm을 실행한 기능 검사이며 공식 병렬도 4·600초 M4 캠페인 결과가 아님.
- 과거 Docker 측정 숫자는 참고 자료이며 새 코드의 baseline으로 재사용하지 않음.
- 공식 비교는 R1·R2가 확정한 한 머신에서 같은 커밋·시드·예산으로 baseline과 FA를 함께 새로 실행해야 함.
- coverage 추출 성공을 baseline 대비 coverage 개선이나 취약점 발견으로 해석하지 않음.
- macOS ASan 실행은 무응답으로 중단했으며 메모리 검증 근거는 성공한 Linux Docker 실행임.

## 재현 명령

- PR #53의 시작 시드가 `corpus/rlc/`에 있는 상태에서 실행함.
- 출력 경로는 매번 새 디렉터리를 사용함.

```sh
OCUDU_FUZZ_SKIP_KNOWN=1 JOBS=4 ./scripts/build.sh
python3 -B -m unittest discover -s mutation/rlc/tests -p 'test_*.py' -v
python3 harness/rlc/check_data_fa.py \
  --build-dir build/fuzz --seed-dir corpus/rlc \
  --output out/r3-data-fa-check
```

- `check_data_fa.py`는 시드의 이름·바이트를 확인하고 바이너리·시드 SHA-256과 실행 명령을 `summary.json`에 기록함.
- 입력 시드 안쪽에 출력 경로를 만들려는 경우 거부함.
- 원본 로그와 coverage 자료는 로컬 `out/r3-w4-validation-20261028/`에 보존하며 대량 로그·corpus를 커밋하지 않음.

## 공식 실험까지 남은 항목

| 항목 | 현재 상태와 필요한 작업 |
|---|---|
| W4 data SN·segmentation | 코어·FA 연결·Docker 실행 검증을 완료함 |
| H11 공통 계측 | #42와 공통 `mutate()`의 연결이 필요하며 R3 wrapper에서 임의로 대체 집계하지 않음 |
| STATUS FA 2종 | 별도 STATUS 변경에서 E 비트·NACK 구조 편집·FA 연결을 완료함 |
| D24 baseline 7 + FA 7 | STATUS 후속을 합쳐 바이너리 구성을 충족함; 공통 계측 인수는 남아 있음 |
| PR 상태 | 공통 계측 통합 전까지 Draft를 유지함 |

- RLC 시드 64개는 [PR #53](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/53)으로 분리함.
- STATUS 날짜별 일정은 [PR #54](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/54)로 분리함.
- 코어 보완과 하니스 연결은 서로 다른 커밋으로 구분함.
- 공통 계약·공식 milestones·다른 사람 브랜치·PR 댓글은 변경하지 않음.
