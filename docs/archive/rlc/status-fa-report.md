# R3 · STATUS FA 2종 구현·Docker 검증

- 2026-10-28 기준 STATUS SN12·SN18의 필드 변형과 FA 하니스 연결을 완료함.
- 수신 확인 번호·누락 번호·누락된 조각 범위·NACK 목록 구조를 바꾸도록 구현함.
- 기존 STATUS baseline과 같은 OCUDU 파서를 사용하며 FA에만 변형 코드를 연결함.
- data FA 4종과 합쳐 RLC baseline 6종·FA 6종의 구성을 갖춤.
- R3 파일만 수정했으며 공통 엔진·러너·MAC·평가 코드와 OCUDU 원본은 수정하지 않음.

| 설정 | baseline | 추가한 FA |
|---|---|---|
| STATUS / SN 12 bit | `rlc_am_status_sn12_fuzzer` | `rlc_am_status_sn12_fa_fuzzer` |
| STATUS / SN 18 bit | `rlc_am_status_sn18_fuzzer` | `rlc_am_status_sn18_fa_fuzzer` |

## 구현한 변형

| 대상 | 의미 | 수행한 작업 |
|---|---|---|
| ACK_SN | 수신 확인에 사용하는 번호임 | 0·1·최댓값-1·최댓값으로 변경함 |
| NACK_SN | 다시 받아야 할 데이터 번호임 | SN 폭에 맞는 정수 경계로 변경함 |
| SOstart·SOend | 다시 받아야 할 조각의 시작·끝 위치임 | 0·1·255·256·65534·65535로 변경함 |
| NACK_range | 연속해서 빠진 데이터의 개수임 | 0·1·2·254·255로 변경함 |
| E1 | 다음 NACK 항목의 존재를 나타냄 | 항목을 추가하거나 뒤쪽 목록을 제거하고 연결을 맞춤 |
| E2 | 조각의 시작·끝 위치 4 bytes의 존재를 나타냄 | 비트와 SO 쌍을 함께 추가·제거함 |
| E3 | NACK_range 1 byte의 존재를 나타냄 | 비트와 range 공간을 함께 추가·제거함 |
| NACK 목록 | 누락 데이터·조각의 반복 목록임 | 앞·중간·끝 삽입과 연속 구간 삭제를 처리함 |
| 구조 불일치 | 제어 비트와 실제 길이가 어긋난 입력임 | E 비트만 변경하거나 입력을 절단하는 연산을 분리함 |

- 12비트와 18비트의 비트 위치·헤더 길이는 기존 RLC 카탈로그에서 생성함.
- 기존 schema adapter 검증을 재사용하며 잘못된 타입·중복·겹침·지원하지 않는 배치를 거부함.
- 새 SO 쌍은 시작 0·끝 65535로 초기화함.
- 새 NACK_range는 1로 초기화함.
- 새 NACK은 확장 없는 형식과 예약 비트 0으로 만들며 SN은 경계값을 선택함.
- 변경 대상으로 선택하지 않은 ACK·NACK 내용·D/C·CPT·예약 비트는 보존함.
- 구조가 바뀌면 다음 호출에서 현재 바이트를 다시 해석해 필드 위치를 계산함.
- 같은 정수 값은 변형 후보에서 제외함.
- 512는 OCUDU의 메모리 예약 크기이므로 프로토콜 목록 상한으로 사용하지 않음.

## 코드 구성과 경계 처리

| 파일 | 역할 |
|---|---|
| `mutation/rlc/status_mutator.h/.cpp` | STATUS 필드·NACK 목록 해석과 실제 바이트 편집을 처리함 |
| `mutation/rlc/generate_status_layout.py` | 고정 헤더 2개·NACK 배치 8개의 C++ 표를 생성함 |
| `harness/rlc/rlc_status_mutator.cpp` | 공통 RNG·비율 선택·실제 libFuzzer fallback을 연결함 |
| `harness/rlc/CMakeLists.txt` | STATUS FA 2종과 별도 검사 실행 파일을 등록함 |
| `mutation/rlc/tests/status_*` | 독립 바이트 예제·메모리 범위·실제 파서·어댑터를 검사함 |
| `harness/rlc/check_status_fa.py` | 시작 시드·H10 재생·baseline/FA 실행을 재현함 |

```cpp
if (!current.header_complete || !current.chain_complete || current.trailing_data) return result;
```

- 헤더나 NACK 목록이 잘렸거나 목록 뒤에 해석되지 않은 바이트가 있으면 구조 편집을 적용하지 않음.
- 온전히 존재하는 정수 필드는 해당 범위 안에서 변경할 수 있음.
- 성장에 필요한 크기를 먼저 검사하며 용량이 부족하면 원본을 유지함.
- 빈 입력은 용량이 3 bytes 이상인 경우 ACK-only 형식으로 시작할 수 있음.
- 0용량에서는 버퍼를 읽거나 기본 변형 함수를 호출하지 않음.
- 잘못된 D/C·CPT·예약 비트는 구조 편집 과정에서 자동으로 정상화하지 않음.
- 파서가 입력을 거부하는 것은 정상 결과이며 sanitizer 실패와 구분함.

```cpp
const auto result = r3_rlc::status::mutate(data, size, max_size, selected, rng);
return result.use_byte_fallback ? LLVMFuzzerMutate(data, result.size, max_size) : result.size;
```

- 공통 splitmix64 RNG를 재사용함.
- `OCUDU_MUTATE_FA_RATIO`는 0~100이며 기본값은 50임.
- 필드 경로를 골라도 적용 불가이면 실제 기본 변형을 한 번 호출함.
- FA100은 필드 경로 선택 비율이며 실제 필드 적용률 100%를 뜻하지 않음.
- H10은 기존 파서 wrapper에서 입력당 한 번 기록함.
- 공통 H11 계측을 대신하는 별도 카운터는 추가하지 않음.

## Docker 검증 결과

- 환경은 Ubuntu 24.04·Linux aarch64·Clang/LLVM 18.1.3임.
- 실행 소스는 `edffac3a34bf3db017b89668fa450d9b5dca9158`임.
- OCUDU는 `ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d`로 고정함.
- 시작 시드는 PR #53의 `c6aadb7` 바이트를 사용함.
- 기존 사용자 작업 트리를 보존하고 Docker 임시 복사본에서 빌드·실행함.

| 검사 | 결과 |
|---|---|
| Python 생성기·adapter | 신규 STATUS 9개 포함 29/29 통과함 |
| STATUS 코어 ASan·UBSan(no-recover) | 7개 검사 그룹 통과함 |
| 독립 바이트 배치·확장 전환 | 배치 8개·시작/도착 확장 조합 32개를 확인함 |
| 메모리·목록 경계 | 모든 잘린 prefix·정확한 할당 크기·용량 부족·600 NACK·삽입/삭제를 확인함 |
| 실제 OCUDU 파서 대조 | 214/214 통과함 |
| 어댑터 | 2 profile × 비율 0/50/100 통과함 |
| 설정 처리 | 기본값 2건·잘못된 비율 거부 12건 통과함 |
| 시작 시드·H10 | 28개 시드 × baseline/FA = 56/56 통과함 |
| libFuzzer 실행 | 2 profile × baseline/FA50/FA100 × 20,000회 = 120,000회 통과함 |
| 전체 타깃 구성 | `REQUIRE_FIELD_AWARE=ON`으로 baseline 7개·FA 7개 빌드·링크 성공함 |
| 기존 data 회귀 | 앞서 검증한 data baseline·FA 8개의 바이너리 해시가 동일함 |
| coverage | RLC 12개 빌드와 STATUS baseline·FA 4개 각 1,000회 실행·llvm-cov 추출 성공함 |
| 실제 러너 | STATUS baseline·FA 4개 각 2,000회 실행·결과 저장·H10 수집 성공함 |
| 러너 시드 일치 | 각 설정의 baseline·FA 시작 corpus 해시가 동일함 |
| 검사기 보호 조건 | 시드 내부 출력 경로와 변경된 시드를 결과 생성 전에 거부함 |

- 실제 파서는 인접 NACK을 합칠 수 있으므로 독립 예제와 비교 기준에서 이를 고려함.
- fuzz 빌드는 libFuzzer·ASan·UBSan을 사용하며 coverage 빌드는 별도 profile 계측을 사용함.
- 각 arm에 같은 시작 corpus를 새로 복사하고 앞선 실행의 생성 입력을 다음 arm에 넘기지 않음.
- smoke 설정은 `-seed=1 -len_control=100 -max_len=4096 -timeout=5 -rss_limit_mb=2048`임.
- 직접 실행에서는 sanitizer 오류가 없었으며 러너의 finding·인프라 오류도 0건임.
- coverage 추출은 원 파서와 STATUS 코어의 실행을 확인하는 용도임.
- 이 짧은 검증 실행으로 성능 우열·coverage 개선·취약점 유무 전체를 단정하지 않음.

## 재현 명령

- data PR #45와 STATUS 변경이 함께 반영되고 PR #53의 `corpus/rlc/` 시드가 있는 상태에서 실행함.
- 출력 디렉터리는 매번 새 경로를 사용함.

```sh
REQUIRE_FIELD_AWARE=ON OCUDU_FUZZ_SKIP_KNOWN=1 JOBS=4 ./scripts/build.sh
cmake --build build/fuzz --target r3_rlc_status_checks -j4
set -a
. oracle/sanitizer.env
set +a
build/fuzz/ocudu_fuzz_rlc/r3_rlc_status_mutator_test
build/fuzz/ocudu_fuzz_rlc/r3_rlc_status_parser_test
for p in 0 1; do
  for ratio in 0 50 100; do
    OCUDU_MUTATE_FA_RATIO=$ratio build/fuzz/ocudu_fuzz_rlc/r3_rlc_status_adapter_${p}_test $ratio
  done
done
python3 -B -m unittest discover -s mutation/rlc/tests -p 'test_*.py' -v
python3 harness/rlc/check_status_fa.py \
  --build-dir build/fuzz --seed-dir corpus/rlc --output out/r3-status-check
```

- `check_status_fa.py`는 시드 이름·바이트를 먼저 확인하고 바이너리·시드 해시와 실행 명령을 `summary.json`에 기록함.
- 현재 `runner/run.py`에서는 FA 이름과 baseline 시드 디렉터리를 `--seed-map`으로 명시해 검증함.
- 기존 `runner/experiment.py`의 실험 구성도 같은 시드를 두 arm에 매핑하는 방식을 사용함.
- 검증 자료는 로컬 `out/r3-status-validation-20261028/`에 보존하며 로그·생성 corpus·바이너리는 커밋하지 않음.

## 인계 상태

- STATUS FA 2종 구현·Docker 검증·러너 실행을 완료함.
- data와 STATUS를 합친 RLC FA 6종의 바이너리 구성을 완료함.
- 기존 공통 H11 계측 연결은 별도 미결 사항으로 남아 있음.
- 바이너리 14개가 갖춰졌다는 사실을 공식 `fallback_ratio` 수집 완료로 간주하지 않음.
- 공식 M4 측정은 R1·R2가 정한 한 머신에서 같은 코드·시드·예산·병렬도로 수행해야 함.
- 이전 Docker 실행의 숫자를 새 코드의 baseline 결과로 재사용하지 않음.
