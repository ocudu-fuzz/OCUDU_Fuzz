# R3 · mutation API v2.1 RLC 확장 제안

- 작성일은 2026-10-20임.
- RLC의 정수 필드와 가변 헤더를 공통 mutation API에 연결하기 위한 제안임.
- MAC v2의 연산자 6개와 M3 일정은 그대로 유지하는 안임.
- R3의 `mutation/rlc` 프로파일별 `resolve` 구현·검증 담당을 수락함.
- 이 문서는 R3 제안 완료를 나타내며 공통 계약 승인이나 RLC 연산자 구현 완료를 나타내지는 않음.

| 구분 | 제안 내용 | 담당 및 완료 기준 |
|---|---|---|
| 공통 필드 | `uint`, 범용 `enum`을 RLC 정수·선택 필드에 사용함 | R2 공통 타입·로더에 연결하고 R4가 계약 승인함 |
| RLC 해석 | 고정 profile의 family·SN 폭과 현재 SI/E 비트로 실제 필드 위치를 계산함 | R3가 `mutation/rlc`에서 구현·검증함 |
| data 확장 | SN/SO 경계와 SI 전이를 먼저 적용함 | UM6·UM12·AM data12·AM data18을 별도 검증함 |
| STATUS 확장 | E1/E2/E3 전이와 NACK 체인 삽입·축소를 별도 단계로 적용함 | AM STATUS12·AM STATUS18을 별도 검증함 |
| 일정 | RLC 확장 승인을 MAC v2 승인 조건으로 두지 않음 | RLC 적용 전에 R2·R3·R4가 확정함 |

## 1. 기준 계약과 적용 범위

- 검토한 v2 문서는 [PR #34의 `bb423b78aad2a3c162c836eb65fece3a98f18394`](https://github.com/ocudu-fuzz/OCUDU_Fuzz/blob/bb423b78aad2a3c162c836eb65fece3a98f18394/docs/contracts/mutation-api.md)임.
- `name`, MSB-first, 정수형 `priority`·`bit_width`, RLC 별도 확장은 [R4 회신](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/34#issuecomment-6262900525)을 기준으로 삼음.
- v2 본문에 남아 있는 `id`는 R4 회신의 `name`으로 맞추는 안임.
- 공통 JSON 로더·RNG·공통 연산자는 R2 담당을 유지함.
- R3는 공통 엔진을 복제하지 않고 RLC 스키마·resolver·구조 편집을 연결함.
- `config_schema.json`은 RLC 스키마를 참조하며 wire 비트 배치를 중복 정의하지 않음.
- 입력·출력은 설정 선택용 접두 바이트가 없는 raw RLC PDU임.
- `mode`, `pdu_kind`, `sn_bits`는 profile이 고정하며 입력에서 추측하지 않음.
- TM, 재조립 상태, 수신창, timer, runtime config 변경은 이 확장 범위에 포함하지 않음.

## 2. kind와 로더 입력

| JSON kind | RLC 필드 | 연산 연결 |
|---|---|---|
| `uint` | SN·ACK_SN·NACK_SN·SO·SOstart·SOend·NACK_range | 폭에 맞는 정수 경계 후보를 선택함 |
| `enum` | SI·D/C·CPT | 정의된 값 전이와 별도 비정상 값 후보를 구분함 |
| `flag` | P·E1·E2·E3 | 단일 비트 변경과 구조 편집을 구분함 |
| `reserved` | R | 해당 필드 범위 안에서만 변경함 |
| `chain` | STATUS NACK 목록의 구조 descriptor | 스칼라 필드와 분리해 반복 항목을 편집함 |

- `si`, `sn`, `so`, `e`를 별도 scalar kind로 추가하지 않음.
- `uint`를 `length`로, CPT를 `lcid_enum`으로 치환하지 않음.
- STATUS에는 wire count 필드가 없으므로 NACK 수를 가짜 `count` FieldSpec으로 만들지 않음.
- scalar FieldSpec의 최소 필드는 `name`, `bit_offset`, `bit_width`, `kind`, `priority`임.
- 기본 출력은 `name`을 사용하고 v2 본문의 `id` 소비자에는 `--field-key id`로 별도 호환 뷰를 생성함.
- 두 뷰의 필드 식별값·좌표·형은 같으며 한 record에 `name`과 `id`를 동시에 넣지 않음.
- `bit_offset`, `bit_width`, `priority`는 JSON 정수로 제공함.
- offset은 첫 octet의 MSB를 0으로 하는 MSB0 기준임.
- 반복 항목의 스키마 좌표는 해당 NACK 시작 기준이며 resolver 반환 좌표는 PDU 시작 기준으로 변환함.
- 조건에 따라 겹치는 스키마 필드는 선택된 variant 안에서만 활성화함.
- 동일한 `name`을 갖는 반복 필드는 `profile + variant + NACK index + name`으로 구분함.
- `priority`는 후보 선택 가중치이며 필드 존재 여부나 parser 승인 조건으로 사용하지 않음.

```json
{
  "name": "SN",
  "bit_offset": 4,
  "bit_width": 12,
  "kind": "uint",
  "priority": 100
}
```

- 위 예시는 UM12의 segmented variant에서 활성화되는 SN의 최소 로더 표현임.
- `name`과 field 이름은 현재 [RLC 카탈로그](../../../schemas/rlc_pdu_schema.json)를 유지함.
- 별도 로더 매핑 작업은 `mutation/rlc/schema_adapter.py`에서 6 profile·26 layout의 로더용 뷰를 생성하는 범위임.
- 매핑 설명은 별도 산출물 `docs/roles/R3-rlc/loader-schema-handoff.md`에서 관리하며 공통 runtime 로더 구현·승인과 구분함.
- `chain` descriptor에는 시작 위치·연결 필드·항목 variant·항목 길이 규칙이 필요함.
- 로더용 뷰에서는 `structures`에 chain descriptor를 두며 NACK 필드의 `offset_origin`은 `current_nack_start`로 표시함.
- `chain` descriptor 자체에는 가짜 정수 비트폭을 부여하지 않음.
- 로더는 scalar 목록과 구조 descriptor를 분리해 전달하며 descriptor의 최종 공통 타입 이름은 P5 확정 사항임.

## 3. resolve 담당과 안전 조건

- R3가 UM data·AM data·AM STATUS의 프로파일별 `resolve`를 담당하는 데 동의함.
- profile별 Schema가 family와 SN 폭을 capture하는 방식을 사용함.
- 이 방식에서는 현재 `resolve(span<const uint8_t>)`에 runtime config 인자를 추가할 필요가 없음.
- resolver는 파서 승인 전에도 실행 가능해야 하며 정상 PDU만 처리하는 사전 필터로 사용하지 않음.
- 현재 입력에 온전히 존재하는 필드만 읽기·쓰기 가능한 필드로 반환함.
- 필요한 필드가 잘렸으면 해당 필드를 반환하지 않고 길이 부족 위치를 별도 구조 metadata로 기록하는 안임.
- NACK 순회는 매 항목에서 cursor가 전진해야 하며 입력 끝을 넘는 항목은 읽지 않음.
- 구조 편집 전에 결과 크기를 계산하고 `max_size`를 넘으면 원본을 유지한 채 적용 불가를 반환함.
- 더하기·곱하기 이전에 남은 길이를 기준으로 범위를 검사해 offset 계산 overflow를 방지함.
- SI/E 비트 또는 byte 배치가 바뀌면 기존 resolved offset을 폐기하고 다시 resolve함.
- R3 resolver의 반환 결과에는 profile·필드 경로·실제 bit offset·폭과 읽을 수 있는 범위를 포함하는 안임.
- 공통 `ResolvedField`의 C++ 타입과 바인딩 이름은 R2 구현과 맞추며 R3가 별도 공통 API를 만들지 않음.

## 4. 제안 연산자와 결과 규칙

| 연산 ID | 적용 대상 | 적용 결과 |
|---|---|---|
| `rlc.uint_boundary` | 현재 존재하는 SN/SO 계열 정수 | 필드의 표현 가능한 경계값으로 변경하고 다른 비트를 보존함 |
| `rlc.si_transition` | UM·AM data의 SI | 필요한 SN/SO 공간을 넣거나 제거하고 payload를 새 위치로 이동함 |
| `rlc.status_extension` | STATUS의 E1/E2/E3 | 제어 비트와 해당 항목·확장 byte를 함께 변경함 |
| `rlc.status_nack_insert` | STATUS NACK chain | 한 항목을 삽입하고 연결 비트를 다시 계산함 |
| `rlc.status_nack_shrink` | STATUS NACK chain | 선택한 연속 항목 구간을 제거하고 연결 비트를 다시 계산함 |
| `rlc.structure_mismatch` | SI/E 제어 비트 또는 구조 경계 | 제어 비트와 실제 byte 수의 불일치를 의도적으로 남김 |

- 이 연산 ID는 RLC 확장 제안이며 MAC의 고정 6개 목록에 추가하지 않음.
- reserved·flag scalar 변경과 truncation은 공통 연산자를 재사용함.
- 구조를 유지하는 연산과 의도적으로 불일치를 만드는 연산을 분리해 실행 기록에 남기는 안임.
- 구조 유지란 필드 배치가 해석 가능하다는 의미이며 수신창·ACK/NACK 의미까지 정상이라는 뜻은 아님.

### 정수 경계

| 폭 | 후보값 |
|---|---|
| 6 bit SN | `0`, `1`, `62`, `63` |
| 12 bit SN 계열 | `0`, `1`, `4094`, `4095` |
| 18 bit SN 계열 | `0`, `1`, `262142`, `262143` |
| 16 bit SO 계열 | `0`, `1`, `255`, `256`, `65534`, `65535` |
| 8 bit NACK_range | `0`, `1`, `2`, `254`, `255` |

- 후보 중 현재 값과 같은 값은 제외한 뒤 공통 RNG로 선택하는 안임.
- `max + 1`은 해당 폭에 인코딩할 수 없으므로 경계 후보로 제공하지 않음.
- wrap 검증이 필요하면 `max → 0`으로 명시하며 overflow 값을 인코딩한 것으로 기록하지 않음.
- SOend의 `65535`는 일반 최대값과 끝 지시 의미를 함께 가진 입력으로 보존함.
- NACK_range=0은 의미 경계 후보로 분리하며 정상 STATUS 생성 기본값으로 쓰지 않음.
- 의미 경계 후보의 parser 거부를 sanitizer 실패로 판정하지 않음.

### SI와 E 전이

- SI 전이에서는 기존 payload 시작 위치를 먼저 계산하고 새 헤더 뒤로 payload를 그대로 옮기는 안임.
- 새 SN이 필요한 UM 전이에서는 정수 경계 후보로 초기화하며 기존 SN이 있으면 보존함.
- 새 SO가 필요하면 기본값 1로 초기화하며 SO=0 경계는 정수 연산으로 별도 탐색함.
- 새 reserved 영역은 0으로 초기화하고 변경하지 않은 기존 필드와 payload는 보존함.
- E2 추가·제거는 SOstart/SOend 쌍의 4 bytes를 한 단위로 다룸.
- E3 추가·제거는 NACK_range 1 byte를 다루며 E2 확장 뒤에 배치함.
- E2를 새로 추가할 때는 SOstart=0·SOend=65535로 초기화하는 안임.
- E3를 새로 추가할 때는 NACK_range=1로 초기화하는 안임.
- E1의 구조 유지 전이는 끝 NACK 추가 또는 해당 위치 이후 chain 제거로 처리함.
- 길이 부족 입력을 구조 유지 연산으로 임의 복구하지 않고 적용 불가로 반환함.
- `rlc.structure_mismatch`는 제어 비트만 바꾸거나 요구되는 필드 경계에서 절단하며 자동 복구하지 않음.

### STATUS NACK 삽입·축소

- 삽입 위치는 해석 가능한 항목 경계 중에서 선택함.
- 빈 목록에는 고정 헤더 직후에 첫 항목을 넣음.
- 새 항목은 E2=0·E3=0, reserved=0으로 만들고 NACK_SN은 해당 폭의 경계 후보에서 선택하는 안임.
- 앞 연결 비트는 새 항목을 가리키도록 1로 설정하고 새 항목의 E1은 뒤 항목 유무에 맞춤.
- 축소는 하나 이상의 연속된 완전한 항목을 제거하며 모든 항목을 제거하는 경우도 포함함.
- 제거 후 앞 항목의 E1 또는 고정 헤더 E1을 남은 chain에 맞추며 마지막 E1은 0으로 맞춤.
- 고정 헤더 ACK_SN과 유지되는 NACK 내용은 보존함.
- 입력에 해석되지 않은 tail이 있으면 구조 유지 chain 편집은 적용하지 않는 안임.
- 반복 수는 입력·출력 byte 예산으로 제한하며 MAC의 4096을 RLC 한도로 전용하지 않음.
- `RLC_AM_NR_TYP_NACKS=512`는 reserve 값이므로 프로토콜 상한으로 사용하지 않음.

## 5. RNG·적용 불가·계수

- RLC 필드 선택과 연산은 공통 seed 기반 RNG를 재사용함.
- 같은 raw input·profile·schema/API 버전·`max_size`·Seed에서는 같은 RLC 편집 결과 또는 같은 적용 불가 결과를 내는 안임.
- 후보 목록 순서는 스키마 순서와 NACK index 순서로 고정함.
- 구조 유지 후보가 없거나 공간이 부족하면 중간 변경 없이 원본과 적용 불가 상태를 반환함.
- 하니스는 적용 불가일 때 v2 방침대로 `LLVMFuzzerMutate`를 한 번 호출하는 안임.
- `max_size=0`이면 버퍼를 접근하지 않고 길이 0을 반환하며 fallback을 호출하지 않음.
- 이 0용량 경로도 `mutate()` 전체 호출 수에는 포함하지만 fallback 호출 수에는 포함하지 않음.
- 입력 크기가 `max_size`보다 큰 직접 호출은 계약 위반으로 단위 검증에서 분리함.
- 해당 방어 경로에서는 버퍼를 변경하지 않고 `max_size`를 반환해 출력 상한을 지키는 안임.
- `LLVMFuzzerMutate`는 별도 Seed 인자를 받지 않으므로 fallback까지 포함한 전체 결과의 단독 Seed 결정론을 자동으로 주장하지 않음.
- 전체 fallback 재현은 같은 엔진 버전·실행 seed·호출 순서를 재생하는 방식으로 검증하는 안임.
- 단일 `(input, Seed)`만으로 fallback 결과까지 고정해야 한다면 공통 fallback RNG 방식의 추가 합의가 필요함.

| 값 | 분모·분자 및 의미 | 담당 |
|---|---|---|
| `fallback_ratio` | 실제 fallback한 `mutate()` 호출 수 / 전체 `mutate()` 호출 수임 | 정의 확정 R4, 카운터·러너 출력 R1 |
| H10 `inputs`·`accepted` | 실제 파서 호출의 입력 수·승인 수임 | 각 하니스가 판정 뒤 `count_input()`을 1회 호출함 |
| RLC 연산 결과 | 적용·적용 불가·선택 연산 ID를 구분하는 검증 자료임 | R3 검증 및 공통 계측 계약에 맞춰 연결함 |

- fallback 요청이 실제로 바이트를 바꾸지 않았더라도 기본 변형을 호출했으면 fallback으로 셈함.
- mutator 안에서 H10 `count_input()`을 호출하지 않음.
- fallback 비율을 parser invalid 비율이나 실행 횟수로 대신 계산하지 않음.

## 6. 단계별 구현과 수용 기준

| 단계 | 범위 | 완료 판정에 필요한 증거 |
|---|---|---|
| 계약·로더 표현 | 최소 scalar 필드·kind·구조 descriptor·R3 담당 | 6 profile의 매핑 검사와 R2·R4 계약 확인이 필요함 |
| data 적용 | UM6·UM12·AM data12·AM data18의 정수 경계·SI | 독립 wire 벡터·SI 전이·크기 상한·payload 보존·sanitizer 결과가 필요함 |
| STATUS 적용 | STATUS12·STATUS18의 정수 경계·E 전이·NACK 편집 | E2/E3 4조합·0/1/복수 NACK·각 필드 절단·재연결 검증이 필요함 |
| 러너 연결 | 기존 baseline과 별도 `*_fa_fuzzer` | 동일 corpus·예산·seed 조건, H10과 fallback 지표 분리 확인이 필요함 |

- data 단계 완료만으로 STATUS 단계나 v2.1 전체 구현 완료를 표시하지 않음.
- W4 SN·segmentation 작업과 STATUS 후속 작업은 별도 커밋·PR로 구분함.
- STATUS 일정은 RLC 확장 검토 때 정하며 MAC 구현·승인 일정을 이동시키지 않음.
- 모든 profile에서 빈 입력과 각 최소 헤더의 모든 prefix를 resolver에 입력해 범위를 확인함.
- 정수 변경은 독립 hex 벡터의 기대값과 비교하고 인접 비트 보존을 확인함.
- 구조 유지 전이는 변경 후 다시 resolve한 좌표·소비 길이·유지된 payload 또는 항목을 비교함.
- `max_size`가 필요한 크기보다 1 작은 경우·같은 경우·1 큰 경우를 각각 확인함.
- 결정론 검사는 동일한 조건에서 최소 3회 재실행해 byte 결과와 적용 상태를 비교함.
- ASan/UBSan 실행에서 잘린 필드 접근·범위 밖 이동·종료하지 않는 NACK 순회가 없는지 확인함.
- 의도적 불일치 입력은 파서에 그대로 전달하며 정상 거부를 실패로 집계하지 않음.
- 실제 실행 로그가 생기기 전에는 coverage 개선이나 취약점 발견을 주장하지 않음.

## 7. 승인 경로와 남은 결정

| 확인할 결정 | R3 제안 | 확인 담당 |
|---|---|---|
| MAC와 RLC 범위 분리 | MAC 6개는 유지하고 RLC v2.1은 별도로 승인함 | R2·R4 |
| kind·구조 타입 | scalar 4종과 별도 chain descriptor로 구분함 | R2·R4 |
| resolve 책임 | R3가 RLC profile·조건부 필드·반복 항목 해석을 맡음 | R3 수락 완료, R2 인터페이스 확인 |
| 적용 불가·재현 | 원본 보존 후 기본 fallback 1회, fallback 재현 조건은 §5를 따름 | R2·R4 |
| 공통 계측 | H10과 fallback 카운터를 분리함 | R1·R4 |

- R3 제안 → R2 공통 인터페이스 검토 → R4 승인 → 총괄 decision-log 기록 순서로 확정하는 안임.
- 이 문서 작성만으로 #34 승인이나 decision-log 변경이 이루어졌다고 간주하지 않음.
- 공통 계약·R1 러너·R2 MAC 파일은 이 제안에서 수정하지 않음.

## 8. 표준 근거

- 기준판은 [TS 38.322 / ETSI TS 138 322 V18.2.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138322/18.02.00_60/ts_138322v180200p.pdf)임.

| 확인 대상 | 근거 |
|---|---|
| UM·AM SN 길이 | §6.2.3.3임 |
| SI `00/01/10/11` = 전체/첫/마지막/중간 | §6.2.3.4, Table 6.2.3.4-1임 |
| UM·AM data 헤더 | §6.2.2.3·§6.2.2.4임 |
| STATUS 배치 | §6.2.2.5임 |
| ACK_SN·E1·NACK_SN | §6.2.3.10·§6.2.3.11·§6.2.3.12임 |
| E2·SOstart·SOend | §6.2.3.13·§6.2.3.14·§6.2.3.15임 |
| E3·NACK range | §6.2.3.16·§6.2.3.17임 |

- 표준의 필드 의미와 이 문서의 연산 선택·RNG·fallback 정책 제안은 구분함.
- 세부 wire 배치는 [표준 독해 기록](ts-38.322-notes.md)과 [W2 API 적용 검토](mutation-api-review.md)에 연결함.
