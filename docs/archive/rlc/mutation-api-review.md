# R3 — W2 공통 mutation API RLC 적용 검토

> 2026-10-19 후속: 최신 main 반영, H10·공통 빌드 연동 및 Linux 실행 검증 완료함. 현재 결과는 [리뷰 대응 검증 기록](review-validation-2026-10-19.md)에 정리함. 아래 내용은 2026-10-10 당시의 작업 기록임.

작성: R3 · 2026-10-10 · 범위: A-03 RLC 필드 스키마 / A-05 파서 하니스의 P5 적용 검토

**검토 결과: raw PDU 입출력과 계층별 `resolve` 방향은 RLC에 적용 가능하다. 다만 현재 API는 초안이며, SN/SO 숫자 변형·조건부 필드·STATUS 반복 확장·config 전달 계약이 빠져 있어 공통 mutator 연결 완료로 간주할 수 없다.** W2에서는 R3 스키마와 6개 파서 profile을 준비하고, 공통 엔진 구현과 계약 확정은 각 주인에게 넘긴다.

## 1. 확인한 원본과 확정 상태

| 원본 | 읽은 revision | 확인 결과 |
|---|---|---|
| `origin/main`의 `CONTRIBUTING.md`, `docs/archive/team/owners.md`, `docs/decision-log.md` | `f55c4bdfd05f6a5f660c27375584173a88341aeb` | P2·P4·P5 모두 OPEN. A-03·A-05는 R3, A-02는 R4, A-08은 공용 |
| `origin/docs/mutation-api-v1:docs/contracts/mutation-api.md` | `d6d9aca7e83b5a6180c73ed8ecad01f054302775` | R2 작성 초안, R4 확정 대기 |
| `origin/feat/mutation-api-v1-draft:docs/contracts/mutation-api.md` | 위와 동일 | 같은 커밋·같은 내용. 별도의 확정본이 아님 |
| `origin/r4/config-schema:schemas/config_schema.json` | `f48bc595459f5b15bfa6180b0dccc6cb6b98d878` | `version: 0.1-draft`. RLC 진입점 설명은 있으나 실제 bit layout/resolver 계약은 없음 |
| `origin/r4/state-config-contract:docs/contracts/state-config-injection.md` | `633750cab0408205514d76b577dce5e57c45e359` | 명시적으로 미합의. 설정별 6개 바이너리(B)를 권고 |
| OCUDU `lib/rlc/rlc_um_pdu.h`, `rlc_am_pdu.h`, `rlc_am_pdu.cpp` | `ef6f83ce1c` | 아래 진입점·조건부 읽기·길이 검사를 소스로 대조 |

검토 당시 `origin/main`에는 위 mutation API, config schema, state/config 계약 파일이 없다. 브랜치 문서를 읽은 것은 병합·승인·팀 합의의 증거가 아니다. 확정 판정은 `docs/decision-log.md`에 기록된 결정으로만 한다. 이 검토는 R4 파일, 공용 `docs/contracts/`, `mutation/common/`을 변경하지 않는다.

## 2. 파서 profile과 config 주입 제안

R4의 (B)안을 R3 로컬 하니스 구성으로 채택 제안한다. 각 입력은 **선행 config 바이트가 없는 raw PDU**이며, profile이 함수/생성자 인자의 SN 폭을 고정한다. 최종 바이너리 이름·러너 메타데이터는 P4 확정 사항이다.

| profile 의미 | 주입 config | 진입 인터페이스 | pinned 소스 |
|---|---|---|---|
| UM6 | `rlc_um_sn_size::size6bits` | `rlc_um_read_data_pdu_header(view, sn_size, &header)` | `lib/rlc/rlc_um_pdu.h:58` |
| UM12 | `rlc_um_sn_size::size12bits` | 동일 | 동일 |
| AM data12 | `rlc_am_sn_size::size12bits` | `rlc_am_read_data_pdu_header(view, sn_size, &header)` | `lib/rlc/rlc_am_pdu.h:175` |
| AM data18 | `rlc_am_sn_size::size18bits` | 동일 | 동일 |
| AM STATUS12 | `rlc_am_sn_size::size12bits` | `rlc_am_status_pdu status(sn_size); status.unpack(view)` | `lib/rlc/rlc_am_pdu.cpp:13,398` |
| AM STATUS18 | `rlc_am_sn_size::size18bits` | 동일 | 동일 |

- 모드, PDU family(data/STATUS), SN 폭은 profile config이다. SN 폭은 PDU에서 추론하지 않는다. UM 18·AM 6 같은 잘못된 enum 주입은 wire PDU 퍼징 범위가 아니다.
- TM은 이 세 파서 진입점의 대상이 아니다. R4의 일반 `mode` enum에 TM이 있다고 해서 TM profile을 만들지 않는다.
- SI, P, D/C, CPT, E1/E2/E3는 PDU 비트이다. `reassembling`은 엔티티 상태이며 SI 값도 parser config도 아니다.
- 호출별 header를 초기화하고 STATUS 객체를 새로 만들거나 명시적으로 reset한다. 실패한 parse 뒤의 부분 결과를 다음 입력에 재사용하지 않는다.
- empty/truncated/reserved-bit 입력도 진입점에 전달한다. parse의 `false`는 일반 거부이며 sanitizer crash나 테스트 실패와 동일하지 않다.
- data/STATUS profile은 분리하지만 D/C가 잘못된 입력을 미리 거르지 않는다. 고정 소스의 AM data reader는 D/C를 읽고도 control 값을 직접 거부하지 않는다. STATUS unpack은 최소 길이 검사 후 D/C와 CPT를 검증한다. 따라서 `D/C=0 → AM data reader는 반드시 false` 같은 oracle은 만들지 않는다.
- `is_control_pdu(view)`를 빈 입력에 직접 호출해 분류하지 않는다. 해당 helper는 첫 바이트를 직접 읽으므로 W2에서는 안전한 길이 검사를 포함한 `status.unpack(view)` 자체가 진입점이다.

R4 스키마의 기존 RLC 구조는 `entry_point_confirmed`, `note_stateless`, `fields[]`이며, `fields`에는 `mode`, `sn_length_um`, `sn_length_am`, `segmentation_state`, `poll_bit`가 있다. 인계 시 이 구조 안에서 mode/family/SN profile을 연결하되, 실제 wire 필드 정의는 A-03 R3 스키마를 참조하는 것이 중복을 줄인다. 이 문서는 R4 파일을 대체하는 새 config schema가 아니다.

## 3. 조건부 필드와 길이 해석

아래 길이는 wire 구조상의 헤더 길이이다. 파서가 payload 존재까지 검증하는지는 별도 관찰값이다. resolver는 표의 조건에 따라 현재 입력에서 실제로 읽을 수 있는 필드만 반환해야 한다.

### UM data

SI는 `00=full SDU`, `01=first`, `10=last`, `11=middle`이다. 네 조합 모두 정의되어 있으므로 SI에 존재하지 않는 enum 값을 생성하는 연산은 없다.

| SN config | SI | SN 존재 | SO 존재 | 헤더 길이 |
|---|---|---|---|---|
| 6 또는 12 | 00 | 없음 | 없음 | 1 byte |
| 6 | 01 | 6 bit | 없음 | 1 byte |
| 12 | 01 | 12 bit | 없음 | 2 bytes |
| 6 | 10 또는 11 | 6 bit | 16 bit | 3 bytes |
| 12 | 10 또는 11 | 12 bit | 16 bit | 4 bytes |

UM full SDU의 첫 byte 하위 6 bit는 SN이 아니라 reserved이다. SI를 full에서 segmented로 바꾸면 같은 비트 위치의 의미가 달라진다. UM12 segmented에서는 첫 byte 중간 2 bit가 reserved이고 SN은 하위 4 bit와 다음 byte에 걸친다. SO는 **SI 조건**으로 존재하며 SO 값이 0인지 여부로 존재를 판정하지 않는다.

고정 소스의 UM reader는 full SDU에서 UM6 하위 6 bit, UM12 하위 4 bit를 검사하고, UM12의 2개 reserved bit는 first segment에서 검사한다. 스키마의 reserved 제약과 현재 구현의 거부 여부는 구분한다. UM reader의 `true`만으로 payload 존재나 재조립 유효성을 단정하지 않는다.

### AM data

AM data는 D/C=1, P 1 bit, SI 2 bit, 항상 존재하는 SN으로 구성된다. AM18에는 첫 byte의 SN 앞에 reserved 2 bit가 있다.

| SN config | SI | SO 존재 | 헤더 길이 |
|---|---|---|---|
| 12 | 00 또는 01 | 없음 | 2 bytes |
| 12 | 10 또는 11 | 16 bit | 4 bytes |
| 18 | 00 또는 01 | 없음 | 3 bytes |
| 18 | 10 또는 11 | 16 bit | 5 bytes |

고정 소스는 시작 시 `size <= 최소 헤더 길이(2 또는 3)`를 거부한다. 이후 SO 두 byte 존재는 검사하지만, SO 뒤에 payload가 남았는지는 별도 검사하지 않는다. 따라서 길이 0, H−1, H, H+1을 각각 corpus/회귀 입력으로 두되, H 자체의 accept/reject를 단일 규칙으로 가정하지 않는다.

### AM STATUS control

STATUS는 D/C=0, CPT=000, ACK_SN, E1과 선택적인 NACK 목록으로 구성된다. data의 P/SI/SN/SO 구조를 STATUS에 적용하지 않는다.

| 부분 | SN12 | SN18 | 조건 |
|---|---|---|---|
| 고정 헤더(ACK_SN·E1 포함) | 3 bytes | 3 bytes | 항상 |
| 각 NACK_SN·E1·E2·E3·reserved | 2 bytes | 3 bytes | 직전 E1=1 |
| SOstart + SOend | 4 bytes | 4 bytes | 해당 NACK의 E2=1 |
| NACK range | 1 byte | 1 byte | 해당 NACK의 E3=1 |

구조가 완결된 STATUS 길이는 `3 + Σ(base_nack + 4×E2 + E3)`이다. 고정 헤더의 E1은 첫 NACK 존재, 각 NACK의 E1은 다음 NACK 존재를 뜻한다. 마지막 NACK E1=0이 정상 체인 종료다. E2 확장이 먼저 오고 E3 확장이 뒤따른다. SN18은 ACK_SN이 첫 3 byte에 걸쳐 있고 E1 위치도 SN12와 다르므로 SN12 offset을 재사용할 수 없다.

SOend=65535는 마지막 byte까지를 나타내는 특수값 후보로 보존한다. range의 0·1·254·255, SOstart/SOend의 0·1·65534·65535와 역전 관계를 변형 대상으로 삼되, 파서 거부가 모든 의미 제약을 보증한다고 간주하지 않는다. `RLC_AM_NR_TYP_NACKS=512`는 vector의 초기 reserve 값이며 프로토콜의 최대 NACK 수가 아니다. 길이 예산은 `max_size`와 러너의 입력 상한으로 제한해야 한다.

## 4. API 초안 연산자 매핑

| 현재 초안 | RLC 적용 | 필요한 보완 / 경계 |
|---|---|---|
| `reserved` / reserved flip | UM reserved, AM18 reserved, STATUS header/NACK reserved | family·SI·SN 폭에 따른 동적 위치를 `resolve`가 계산 |
| `flag` / flag flip | AM D/C·P, STATUS E1/E2/E3 | 비트만 바꿔 불일치를 남기는 경우와 확장 byte를 함께 넣는 경우를 구분 |
| `length` / 0·±1·max | 입력 길이와 조건부 헤더/확장 경계 | RLC에 MAC L 필드가 있는 것처럼 가짜 length field를 만들면 안 됨 |
| length/actual mismatch | SI가 SO를 요구하는데 SO 부족, E1=1인데 다음 NACK 부족, E2/E3가 요구하는 확장 부족 | on-wire 길이 정수를 쓰는 방식이 아니라 제어 비트와 실제 byte 수의 관계로 모델링 |
| `lcid_enum` / invalid enum | STATUS CPT=1…7의 reserved control type 탐색 | generic enum kind 또는 계층별 enum descriptor 필요. CPT를 LCID로 명명하지 않음. SI는 모든 2-bit 값이 정의됨 |
| `count` / count flood | STATUS NACK chain 반복·축소 | on-wire count 필드는 없음. E1 연결과 byte 길이를 다루는 반복 구조 연산 필요 |
| `payload` | UM/AM data payload append/truncate/byte 변형 | STATUS 뒤 임의 byte를 data payload로 명명하지 않음 |
| truncation | SN 경계, SO 각각의 byte, ACK header, NACK base, SO pair, range 직전/도중 | 하니스에서 사전 필터링하지 않고 parser의 부족 길이 경로 도달 |
| 현재 kind에 없음 | SN/ACK_SN/NACK_SN, SO/SOstart/SOend의 정수 경계 | generic unsigned integer·비트폭 경계 연산 확정 필요. 이를 `length`나 `lcid_enum`으로 위장하지 않음 |

SN 후보는 0, 1, max−1, max(6bit=63, 12bit=4095, 18bit=262143)와 wrap 주변이다. 고정 폭 필드에서 max+1은 표현할 수 없으므로 마스킹 시 0으로 wrap되는 것을 명시해야 한다. SN 폭 변경은 별도 profile 선택이며 wire SN 값을 변경하는 연산과 다르다. SN 윈도·재조립 상태 경계를 검사하려면 M5 엔티티 하니스가 필요하다.

## 5. 공통 API에 필요한 최소 계약

1. **Bit convention:** bit offset 0의 위치(MSB-first 여부), byte order, 다중 byte field 읽기/쓰기, reserved bit 보존 정책을 문서화한다. R3 스키마의 convention을 loader가 명시적으로 해석해야 한다.
2. **ResolvedField 정의:** field ID, 실제 offset/width, optional 존재 여부, 반복 NACK index/path, 읽을 수 있는 길이와 요구 길이 중 무엇을 반환하는지 정한다. 초안에는 타입 선언 자체가 없다.
3. **Config 연결:** 초안의 `resolve(span)`에는 config 인자가 없다. 고정 profile별 `Schema`를 만들고 resolver가 family/SN 폭을 capture하는 방식이면 시그니처 변경 없이 가능하다. runtime config 변경을 지원한다면 명시적 context 계약이 필요하다.
4. **부족 길이 처리:** truncated input의 불완전 필드를 읽거나 쓰지 않는다. resolver가 완전한 필드만 반환하면서, 아직 읽지 못한 필드의 예상 길이 경계는 별도 안전한 metadata로 표현할 수 있어야 한다. 진입점 parse 성공 여부가 resolver 실행의 전제여서는 안 된다.
5. **구조 변형:** SI/E1/E2/E3 변형 후 필드 위치가 달라지면 다시 resolve한다. 정상 구조를 유지하는 변형과 의도적인 불일치 변형의 정책/연산 ID를 구분한다. 매번 자동 복구하면 부족 길이 경로를 잃는다.
6. **반복·상한:** STATUS chain을 읽을 때 현재 크기를 넘지 않고 매 반복에서 cursor가 전진해야 한다. output size ≤ `max_size`; integer overflow 없는 offset/width 검사; byte 삽입 실패 시 반환 정책을 공통 엔진이 보장한다.
7. **RNG·재현:** 동일 raw input, profile, schema/API 버전, libFuzzer seed에서 결정론을 보장한다. `LLVMFuzzerCustomMutator(Data, Size, MaxSize, Seed)`의 Seed를 공통 Rng에 어떻게 연결하는지, 실패 시 no-op/fallback 여부를 확정한다.
8. **C++ 타입·바인딩:** 초안은 C++17을 지정하지만 `span`의 namespace/구현을 지정하지 않았다. `std::span`은 C++20이므로 OCUDU span 또는 공통 지원 타입을 명시해야 한다. 헤더 위치·라이브러리 target·JSON loader도 확정 전이다.

합의 후 연결 흐름은 `고정 profile 선택 → A-03 스키마 로드/resolve 바인딩 → LLVMFuzzerCustomMutator에서 공통 mutate 호출 → 변형된 raw PDU를 같은 profile의 parser에 전달`이다. W2 검토에서 공통 mutator나 별도 JSON loader를 중복 구현하지 않는다.

## 6. R4 인계 시 정정·분리할 항목

| R4 초안 내용 | R3 검토 의견 |
|---|---|
| AM data entry가 `lib/rlc/rlc_am_pdu.cpp:174` | pinned 소스는 `lib/rlc/rlc_am_pdu.h:175`. cpp:174는 `unpack_12bit`의 본체 시작 부분. revision과 실제 위치를 함께 갱신 필요 |
| AM18의 reason: “18-bit는 상용 비표준 설정” | 18-bit는 NR AM에 정의된 SN 폭이므로 해당 설명은 정정 필요. “SN 폭별 별도 코드 경로 커버” 정도로 한정 권고 |
| `segmentation_state`에 `reassembling` 포함 | wire SI 네 값과 엔티티의 재조립 상태를 분리. `reassembling`은 M5 상태 모델에만 배치 |
| `poll_bit`를 전체 RLC field로 기재 | AM data에만 조건부 적용. UM·STATUS에는 P bit 없음 |
| `mode` + UM/AM SN enum만 있음 | data/STATUS family와 6개 유효 profile의 조합 제약을 명시 필요 |
| 공통 `declared_length > payload_size` / `R/F` 설명 | RLC 자체의 length/F 필드가 있다는 뜻으로 전용하지 않음. SI/E1/E2/E3 기반 구조 불일치로 대응 |

표의 항목은 R3 검토 의견이며 R4의 공유 스키마를 직접 수정하거나 이미 반영되었다고 표시하지 않는다.

## 7. W2 완료 범위와 결정 대기

| 항목 | 이 검토의 상태 | 담당 / 다음 조건 |
|---|---|---|
| RLC에 대한 API 적용 가능성·공백 검토 | 완료: 3개 parser family/6개 profile, 필드·연산자·조건부 길이 대응 작성 | R3 |
| RLC schema 및 parser 하니스 준비 | 별도 R3 산출물로 진행. 실행 증거는 하니스/주간 보고에 기록 | R3 A-03/A-05 |
| 공통 mutation API 최종 확정·구현 | 미완료, P5 OPEN | R2·R4: kind/resolver/RNG/loader/구조 변형 계약 및 decision-log |
| 6개 profile의 러너 등록·결과 format | 로컬 구성 제안. 팀 공통 계약 미확정 | R1·R2: P4 |
| R4 config schema로 R3 entry 반영 | 인계 제안만 작성. 공유 파일 수정 없음 | R4 A-02, P2 주인 확정 |
| state-aware / config-aware 성능 효과 | 측정·주장하지 않음 | M5 엔티티 확장 및 R4 평가 설계 |

후속 수용 기준: API 확정 revision 고정, 각 profile에서 resolver의 필드 범위 안전성 확인, 6개 raw corpus의 deterministic mutation 재실행, output size 상한 확인, truncated STATUS 확장 회귀 입력과 SI 전이 입력의 sanitizer 실행. 실제 수행하지 않은 항목을 완료 체크하지 않는다.

## 근거 재조회

브랜치 문서는 `git show <위 revision>:<경로>`로 조회했다. OCUDU 소스는 `ef6f83ce1c`의 `lib/rlc/rlc_um_pdu.h:58`, `lib/rlc/rlc_am_pdu.h:175`, `lib/rlc/rlc_am_pdu.cpp:173,283,398`, `include/ocudu/rlc/rlc_config.h:621`을 대조했다. 표준 절의 상세 대조와 스키마는 R3의 별도 W1/W2 산출물을 참조한다. 이 문서는 소스 검토이며 퍼징 실험 결과나 취약점 판정이 아니다.
