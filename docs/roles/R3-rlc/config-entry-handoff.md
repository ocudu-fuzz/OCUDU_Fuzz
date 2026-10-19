# R3 → R4: config_schema.json RLC entry 인계안

작성: 2026-10-10 · A-03=R3, A-02=R4 · P2/P4/P5 OPEN 기준

R3는 [A-03 wire 스키마](../../../schemas/rlc_pdu_schema.json)를 제공한다. R4 소유 `config_schema.json`은 수정하지 않았다. 아래 표와 JSON은 **R4 반영용 제안**이며 독립적인 대체 config schema가 아니다. 기존 R4 브랜치의 RLC 설명은 [mutation API 검토](mutation-api-review.md)의 §6에 정정 의견을 기록했다.

## 고정 소스에서 확인한 entry

| family | 함수 / 생성자 | 코드 |
|---|---|---|
| UM data | `rlc_um_read_data_pdu_header(view, rlc_um_sn_size, &header)` | `lib/rlc/rlc_um_pdu.h:58` |
| AM data | `rlc_am_read_data_pdu_header(view, rlc_am_sn_size, &header)` | `lib/rlc/rlc_am_pdu.h:175` |
| AM STATUS | `rlc_am_status_pdu(rlc_am_sn_size)` 후 `.unpack(view)` | `lib/rlc/rlc_am_pdu.cpp:13,398` |

모든 경로는 OCUDU `ef6f83ce1c` 기준. AM data의 함수 본체는 `.cpp`가 아니라 `.h`에 있다. 실제 UE→gNB 재조립/상태 검증은 이 파서 범위를 넘어선다.

## RLC subsection에 연결할 profile 제안

키 이름은 R4의 최종 config 계약에서 정한다. 아래 값은 R3 소스 및 A-03 profile ID에 대응한다. 입력 파일 안에는 이 metadata를 삽입하지 않는다.

```json
{
  "source_revision": "ef6f83ce1c",
  "field_catalog": "schemas/rlc_pdu_schema.json",
  "input_format": "raw_rlc_pdu",
  "profiles": [
    {"id":"um6", "mode":"UM", "pdu_kind":"data", "sn_bits":6, "target":"rlc_um_data_sn6_fuzzer"},
    {"id":"um12", "mode":"UM", "pdu_kind":"data", "sn_bits":12, "target":"rlc_um_data_sn12_fuzzer"},
    {"id":"am_data12", "mode":"AM", "pdu_kind":"data", "sn_bits":12, "target":"rlc_am_data_sn12_fuzzer"},
    {"id":"am_data18", "mode":"AM", "pdu_kind":"data", "sn_bits":18, "target":"rlc_am_data_sn18_fuzzer"},
    {"id":"am_status12", "mode":"AM", "pdu_kind":"status", "sn_bits":12, "target":"rlc_am_status_sn12_fuzzer"},
    {"id":"am_status18", "mode":"AM", "pdu_kind":"status", "sn_bits":18, "target":"rlc_am_status_sn18_fuzzer"}
  ]
}
```

- 유효 조합은 위 6개로 제한한다. 일반 `mode` enum의 TM은 이번 하니스에 대응하지 않는다.
- UM SN 6/12, AM SN 12/18은 모두 TS 38.322 표준 옵션이다. AM18을 “비표준”으로 설명하지 않는다.
- SI와 P는 wire field이며 별도의 parser 설정이 아니다. P는 AM data에만 있다.
- `reassembling`은 엔티티 상태이므로 SI 4값과 분리한다. 파서 단독 하니스에는 RRC 연결·timer·재조립 context를 주입하지 않는다.
- 함수 반환 `false`는 정상 거부이다. valid ratio, 도달률, 결과 로그를 어떤 기준으로 계산할지는 P4/평가 정의에서 확정한다. 현재 하니스는 실측 결과 로그를 출력하지 않는다.

## 수용 전 확인할 것

R4가 반영할 때 profile ID, source revision, 실제 target 이름, A-03 format version을 함께 고정한다. R1의 target 등록이 끝나야 러너에서 executable을 선택할 수 있다. P5 확정 전에는 이 JSON의 존재만으로 field-aware mutation 연결이 완료되었다고 표시하지 않는다.
