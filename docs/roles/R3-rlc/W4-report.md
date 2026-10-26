# R3 · W4 RLC 변형 코어 점검

- 2026-10-26 기준 기존 W4 코드 초안을 점검함.
- UM 6/12 bit와 AM data 12/18 bit의 SN·SO 변경 및 SI 전이 코어를 독립 빌드함.
- Linux ASan·UBSan 환경에서 기존 코어 테스트 6개 그룹과 카탈로그 검사 6개가 통과함.
- 실제 파서에 연결한 FA 하니스 전체 빌드는 미완료임.
- W4 마일스톤은 완료 처리하지 않음.

| 작업 | 이번에 확인한 내용 | 상태 |
|---|---|---|
| 필드 위치 해석 | SI에 따라 존재하는 SN·SO와 헤더 길이를 계산함 | 독립 검사 통과함 |
| SN·SO 경계값 | 필드 폭 안의 0·1·최댓값 전후 값을 기록함 | 독립 검사 통과함 |
| SI 전이 | 헤더 길이 변경에 맞춰 payload를 이동함 | 64개 전이 검사 통과함 |
| 메모리 범위 | 잘린 필드·용량 부족·0용량·정확한 크기 할당을 검사함 | ASan·UBSan 검사 통과함 |
| FA 하니스 | 4개 data 타깃의 로컬 연결 초안이 존재함 | 누락된 파서 검사 파일로 빌드 실패함 |
| 공통 엔진·계측 | 최신 #34·#39·#42·#44와 연결 조건을 대조함 | 통합·계약 확정 대기임 |
| STATUS 변형 | E 비트·NACK 체인 편집은 별도 v2.1 단계임 | 이번 W4 코어에 포함하지 않음 |

## 코드와 동작

| 파일 | 역할 |
|---|---|
| `mutation/rlc/field_mutator.h` | profile·필드 좌표·변형 결과와 함수 인터페이스를 정의함 |
| `mutation/rlc/field_mutator.cpp` | RLC 필드 해석·정수 기록·SI 전이·변형 선택을 처리함 |
| `mutation/rlc/generate_layout.py` | A-03 카탈로그에서 data 4개 profile의 C++ 배치 표를 생성함 |
| `mutation/rlc/tests/wire_fixtures.h` | 코드 생성 표와 독립적인 16개 바이트 예제를 정의함 |
| `mutation/rlc/tests/field_mutator_test.cpp` | 필드·전이·잘린 입력·용량·재현성을 검사함 |

```cpp
resolved_pdu resolve(const uint8_t* data, size_t size, profile selected);

mutation_result apply(uint8_t* data, size_t size, size_t max_size,
                      profile selected, operation op, uint32_t argument);
```

- `resolve()`는 현재 입력에 온전히 존재하는 필드의 위치·폭·값을 반환함.
- `apply()`는 지정한 필드 변경을 수행하고 결과 크기와 적용 여부를 반환함.
- `profile`은 바이너리 바깥에서 고정한 모드·SN 폭을 뜻함.
- raw PDU 앞에 설정 선택용 바이트를 추가하지 않음.

```cpp
const size_t payload_size = size == 0 ? 1 : size - old.header_bytes;
if (dest.bytes > max_size || payload_size > max_size - dest.bytes) {
  return result;
}
```

- SI 변경으로 필요한 새 헤더 길이와 기존 payload 길이를 합치기 전에 용량을 검사함.
- 용량이 부족하면 payload를 잘라 맞추지 않고 적용하지 않음.
- UM full SDU에서 segmented 형식으로 바뀔 때 새 SN을 0으로 초기화하는 초안임.
- 새 SO가 필요하면 1로 초기화하며 기존 SN·SO가 있으면 보존함.
- 같은 SI로 전이하거나 reserved 비트가 설정된 입력을 처리하는 정책은 추가 점검이 필요함.
- 현재 초안은 SI 헤더를 다시 만들 때 reserved 비트를 0으로 초기화함.
- 현재 정수 기록은 기존 값과 같은 값을 써도 적용으로 표시하므로 no-op 처리 보완이 남아 있음.

## 직접 실행한 검사

| 항목 | 환경 또는 결과 |
|---|---|
| 실행 환경 | Ubuntu 24.04 / Linux aarch64 / Clang 18.1.3임 |
| 검사 방식 | C++17 독립 실행 파일에 ASan·UBSan과 no-recover를 적용함 |
| 필드 해석 | 독립 16개 layout 및 각 헤더의 잘린 prefix를 검사함 |
| 정수 변경 | SN·SO 경계·범위 밖 값·인접 비트 보존을 검사함 |
| SI 전이 | 4개 profile × 시작 SI 4개 × 도착 SI 4개 = 64개임 |
| 용량 제한 | 성장에 필요한 크기보다 1 byte 부족한 경우 원본 보존을 검사함 |
| 반복 재현 | 동일 입력·profile·용량·seed의 코어 결과와 여유 메모리 초기값 독립성을 검사함 |
| 메모리 검사 | 코어 테스트 실행에서 sanitizer 오류 없이 종료함 |
| 카탈로그 회귀 | 기존 `check_schema.py` 6개 검사가 통과함 |

- libFuzzer fallback까지 포함한 전체 실행의 결정론을 검증한 결과는 아님.
- 원래 파서의 승인 여부나 FA 바이너리 링크 성공을 이 코어 검사로 대신하지 않음.
- 과거 W3의 600,000회 baseline 실행을 W4 실행 횟수에 포함하지 않음.

```sh
python3 mutation/rlc/generate_layout.py \
  schemas/rlc_pdu_schema.json /tmp/r3-w4-generated/rlc_layout_generated.h
clang++-18 -std=c++17 -O1 -g \
  -fsanitize=address,undefined -fno-sanitize-recover=undefined \
  -fno-omit-frame-pointer -Imutation/rlc -I/tmp/r3-w4-generated \
  mutation/rlc/field_mutator.cpp mutation/rlc/tests/field_mutator_test.cpp \
  -o /tmp/r3-w4-field-tests
/tmp/r3-w4-field-tests
python3 docs/roles/R3-rlc/check_schema.py
```

- 로컬 `out/r3-w4-validation-20261026/`에 코어·카탈로그·통합 빌드 로그와 소스 SHA-256을 보존함.
- 로그·실행 파일·생성 헤더는 커밋하지 않음.

## 통합 빌드와 남은 작업

- 로컬 하니스 연결 초안에 대해 `JOBS=4 ./scripts/build.sh`를 실행함.
- CMake가 `mutation/rlc/tests/parser_acceptance_test.cpp`를 찾지 못해 generate 단계에서 실패함.
- 이 파일을 작성하고 실제 UM/AM parser의 결과와 변형 결과를 대조해야 함.
- 빌드가 끝나지 않았으므로 FA 4개 타깃의 libFuzzer·H10·coverage 검증 결과는 아직 없음.
- 실패한 하니스 연결 변경은 이번 코어 PR에 포함하지 않고 로컬 초안으로 유지함.
- 먼저 코어의 no-op·reserved 보존 정책과 추가 경계 검사를 정리해야 함.
- 이후 FA 하니스 연결·실제 파서 검사·sanitizer 실행을 별도 커밋으로 완료해야 함.

| 공통 작업 | 2026-10-26 확인 내용 | R3 연결 시 필요한 일 |
|---|---|---|
| #34 API v2 | name·MSB0·정수 priority·RLC v2.1 분리를 반영했으며 R4 승인 대기임 | 확정 인터페이스에 맞춰 연결함 |
| #38 RLC 제안 | R2의 API 정합성 승인이 있으며 R4 적용 범위 승인은 대기임 | data와 STATUS 단계 분리를 유지함 |
| #39 타깃 등록 | 기존 baseline에 FA를 붙이는 helper가 PR에 존재함 | 병합 후 helper를 사용해 연결함 |
| #42 H11 | mutation 호출·fallback 공유 계수 변경이 PR에 존재함 | H10과 분리하여 정확히 한 번 집계함 |
| #44 공통 구현 | Draft이며 로더·fallback·계측은 추가 통합이 필요한 상태임 | RLC layout·구조 연산과 연결 경계를 맞춤 |

- #44 로더는 현재 `subheader.fields`를 읽으므로 #37의 `profiles/layouts` 출력 전체를 바로 넣을 수 없음.
- #44의 기본 변형은 임시 자체 변형이며 실제 libFuzzer fallback 연결과 구분해야 함.
- RLC의 SI 헤더 재배치를 MAC용 구조 연산으로 대신하지 않음.
- 현재 코어의 로컬 seed 선택 방식을 공통 RNG에 연결하는 작업도 남아 있음.
- 다른 팀원 브랜치·공통 엔진·계약 문서·공식 milestones는 수정하지 않음.
- W4 완료 판정은 코어 보완과 실제 FA 하니스 검증 이후로 남겨 둠.
