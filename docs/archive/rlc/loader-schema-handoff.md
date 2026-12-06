# R3 · RLC 로더 입력 형식 완성

- 2026-10-20 기준 RLC 6개 profile의 로더 입력 형식을 완성함.
- 기존 카탈로그의 wire 배치를 유지하고 125개 필드 정의에 정수형 `priority`를 추가함.
- `mutation/rlc/schema_adapter.py`에서 26개 layout을 검증하고 로더용 JSON으로 변환함.
- 현재 #34 본문의 `id` 형식과 R4가 제안한 `name` 형식을 각각 출력함.
- 공통 runtime 로더·RLC resolver·변형 연산자는 이번 변경에 포함하지 않음.

| 작업 | 결과 |
|---|---|
| 원본 스키마 | `schemas/rlc_pdu_schema.json`을 단일 원본으로 유지함 |
| 필수 필드 | 식별자·비트 위치·폭·kind·우선순위가 모든 필드에 존재함 |
| data | UM6·UM12·AM12·AM18 각각 SI 4개 layout을 출력함 |
| STATUS | 12/18 bit 각각 고정 헤더 1개와 NACK 4개 layout을 출력함 |
| 반복 구조 | NACK chain을 scalar 필드와 분리한 descriptor로 출력함 |
| 입력 검증 | 잘못된 형·중복·누락·범위·선택 조건을 오류로 거부함 |
| 검증 결과 | 변환기 13개와 기존 wire 카탈로그 6개 검사가 통과함 |

## 필드 형식

| 키 | 형식 | 의미 |
|---|---|---|
| `name` 또는 `id` | 비어 있지 않은 문자열 | layout 안에서 고유한 필드 이름임 |
| `bit_offset` | 0 이상 정수 | 첫 byte의 MSB를 0으로 하는 비트 위치임 |
| `bit_width` | 1 이상 정수 | 필드 폭임 |
| `kind` | `uint`, `enum`, `flag`, `reserved` | scalar 필드 종류임 |
| `priority` | 1 이상 정수 | 후보 선택에 전달할 가중치임 |
| `constraint` | 선택적 문자열 | 기존 명목값·범위·reserved 규칙을 JSON 문자열로 보존함 |

- `flag`는 1 bit만 허용함.
- 숫자처럼 보이는 문자열과 JSON boolean을 정수로 허용하지 않음.
- `name`과 `id`는 한 record에 함께 넣지 않음.
- 두 출력 모드의 식별값·위치·폭·종류·우선순위는 같음.
- `constraint`의 문자열 형은 #34의 선택적 `std::string constraint`에 맞춘 것임.
- 문자열 안의 JSON 규칙을 공통 엔진에서 해석하는 방식은 R2와 연결할 때 확정해야 함.
- `uint`·범용 `enum`과 chain 표현은 RLC v2.1 연결 대상으로 제안한 것임.
- `--field-key id`는 키 이름 호환 옵션이며 현재 v2 엔진이 RLC kind를 이미 지원한다는 의미는 아님.

```json
{
  "name": "SN",
  "bit_offset": 4,
  "bit_width": 12,
  "kind": "uint",
  "priority": 3,
  "constraint": "{\"maximum\":4095,\"minimum\":0}"
}
```

- UM12의 segmented layout에서 SN은 4번째 bit부터 12 bit를 사용함.
- 위 정의를 `--field-key id`로 출력하면 `name` 키만 `id`로 바뀜.
- 표현 가능한 최대값 4095와 표준 의미상 정상 여부는 별개임.
- 이 제약을 하니스의 입력 사전 필터로 사용하지 않음.

| 필드 | priority 초기값 | 선택 이유 |
|---|---:|---|
| SI·SN·SO·ACK_SN·NACK_SN·NACK_range·E1/E2/E3 | 3 | RLC 정수 경계와 가변 구조 작업의 주요 대상임 |
| D/C·CPT·R | 2 | 헤더 종류·reserved 조건을 확인할 대상임 |
| P | 1 | R4 config의 poll 우선순위와 맞춤 |

- 우선순위는 R3의 초기 가중치이며 효과를 측정해 최적화한 수치는 아님.
- 기존 wire 필드의 위치·폭·명목값은 변경하지 않음.
- 카탈로그 `format_version=1`은 유지하며 `loader_contract` 메타데이터를 추가함.

## layout과 반복 구조

| 출력 위치 | 내용 |
|---|---|
| `profiles[].config` | `mode`, `pdu_kind`, `sn_bits`를 PDU 바깥 설정으로 보존함 |
| `profiles[].layouts[]` | 선택 조건·길이·좌표 원점·필드 목록을 제공함 |
| data의 `si_0`~`si_3` | SI별 활성 필드와 payload 시작 위치를 제공함 |
| STATUS의 `header` | PDU 시작 기준 ACK_SN·E1 등을 제공함 |
| STATUS의 `nack_e2_0_e3_0` 등 | 현재 NACK 시작 기준 필드 위치를 제공함 |
| `profiles[].structures[]` | 첫 NACK 위치·E1 연결 조건·사용할 NACK layout ID를 제공함 |

- chain descriptor는 `kind="chain"`인 구조 설명이며 고정폭 FieldSpec이 아님.
- descriptor에는 가짜 `bit_width`나 wire count 필드를 넣지 않음.
- 고정 헤더의 E1이 첫 NACK을 가리키고 각 NACK의 E1이 다음 항목을 가리킴.
- 같은 NACK layout의 반복 횟수는 입력을 읽는 RLC resolver가 계산해야 함.
- R3가 `mutation/rlc`의 profile별 resolver 구현·검증을 담당함.
- 실제 resolved offset은 현재 NACK 시작 위치를 더해 PDU 기준으로 변환해야 함.
- 현재 어댑터는 PDU를 읽거나 resolver 역할을 대신하지 않음.
- `nominal_seed_minimum_payload_bytes`는 정상 seed 정책이며 파서 승인 조건이 아님.

## 실행과 점검

- 저장소 루트에서 아래 명령으로 생성·검증할 수 있음.
- 생성한 JSON은 빌드 산출물로 사용하며 원본 카탈로그와 중복 커밋하지 않음.

```sh
python3 mutation/rlc/schema_adapter.py --output /tmp/rlc-loader-name.json
python3 mutation/rlc/schema_adapter.py --field-key id --output /tmp/rlc-loader-id.json
python3 -B -m unittest discover -s mutation/rlc/tests -p 'test_schema_adapter.py' -v
python3 schemas/tools/check_rlc_schema.py
```

| 점검 | 확인한 내용 | 결과 |
|---|---|---|
| 전체 형식 | 6 profile·26 layout·125 field와 필수 키·형 | 통과함 |
| 키 호환 | name/id 모드 각각 생성 후 JSON 재로딩·필드 내용 비교 | 통과함 |
| 독립 wire 벡터 | UM12·AM18·STATUS18·NACK 확장의 알려진 값 | 통과함 |
| 반복 구조 | chain과 scalar 분리·NACK 상대 좌표·참조 layout 존재 | 통과함 |
| 재현·보존 | 같은 입력의 출력 일치·입력 카탈로그 변경 없음 | 통과함 |
| 잘못된 스키마 | 필수 키 누락·비정수·중복 이름·겹침·빈 영역·잘못된 선택 조건 거부 | 통과함 |
| CLI 실패 | 잘못된 입력이 기존 출력을 덮어쓰지 않음·원본과 원본의 심볼릭링크/하드링크 출력 금지 | 통과함 |
| 기존 회귀 검사 | SI별 헤더·SN/SO 존재·STATUS 체인·절단 경계 | 6/6 통과함 |

- 이번 점검은 JSON 형식·변환·wire 배치 검증임.
- 공통 C++ 로더와 링크한 실행, resolver, libFuzzer·sanitizer를 이번 변경에서 새로 검증한 것은 아님.
- R2 공통 타입·로더와 R4 계약 승인이 연결되면 해당 runtime 경계의 통합 검증이 추가로 필요함.

## 인계 기준

- #34 R3 체크의 필드 종류·최소 입력 형식·resolve 담당에 대한 R3 측 답변을 문서화함.
- R2는 출력 record를 공통 FieldSpec으로 연결하고 R3는 layout·chain 해석을 맡음.
- canonical `name` 채택, `uint`·`enum` 지원, 구조 descriptor의 공통 타입은 R2·R4가 계약에 확정해야 함.
- [현재 v2 문서](https://github.com/ocudu-fuzz/OCUDU_Fuzz/blob/bb423b78aad2a3c162c836eb65fece3a98f18394/docs/contracts/mutation-api.md)와 [R4 회신](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/34#issuecomment-6262900525)을 구분해 반영함.
- 공통 계약 문서·R2 MAC·R4 config 파일은 이 작업에서 수정하지 않음.
