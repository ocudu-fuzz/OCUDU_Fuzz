# RLC W1 — RLC 진입점 인수 및 코드 확인

확인일: 2026-10-10 · 고정 원본: OCUDU `dev@ef6f83ce1c` · 담당: RLC

인프라 담당이 `harness/rlc/README.md`에 남긴 두 후보(UM data, AM STATUS)를 실제 소스에서 확인하고 AM data reader를 함께 정리했다. 이는 소스 인수 검토이며 팀원의 구두 승인이나 실제 sanitizer 실행을 뜻하지 않는다. 원본 OCUDU는 수정하지 않았다.

## 1. 선정 진입점

| family | 함수 | 설정 | 소스와 본체 형태 |
|---|---|---|---|
| UM data | `bool rlc_um_read_data_pdu_header(const byte_buffer_view&, rlc_um_sn_size, rlc_um_pdu_header*)` | 6/12 bit | [rlc_um_pdu.h:58](https://gitlab.com/ocudu/ocudu/-/blob/ef6f83ce1c/lib/rlc/rlc_um_pdu.h#L58), inline |
| AM data | `bool rlc_am_read_data_pdu_header(const byte_buffer_view&, rlc_am_sn_size, rlc_am_pdu_header*)` | 12/18 bit | [rlc_am_pdu.h:175](https://gitlab.com/ocudu/ocudu/-/blob/ef6f83ce1c/lib/rlc/rlc_am_pdu.h#L175), inline |
| AM STATUS | `rlc_am_status_pdu(sn_size)` 후 `bool unpack(const byte_buffer_view&)` | 12/18 bit | [rlc_am_pdu.cpp:13](https://gitlab.com/ocudu/ocudu/-/blob/ef6f83ce1c/lib/rlc/rlc_am_pdu.cpp#L13), [dispatch :398](https://gitlab.com/ocudu/ocudu/-/blob/ef6f83ce1c/lib/rlc/rlc_am_pdu.cpp#L398), out-of-line |

STATUS의 실제 길이별 구현은 같은 `.cpp`의 `unpack_12bit`(:173) / `unpack_18bit`(:283)다. 생성자로 설정된 SN 폭에 따라 `unpack()`이 분기한다. PDU에 SN 폭 선택 바이트가 있는 것이 아니다.

## 2. 실제 수신 코드와 연결

- UM: [rlc_rx_um_entity::handle_pdu :40](https://gitlab.com/ocudu/ocudu/-/blob/ef6f83ce1c/lib/rlc/rlc_rx_um_entity.cpp#L40) → reader 호출(:47) → payload 길이 검사(:54) → SDU 처리/재조립. 파서 자체는 payload 없는 헤더를 허용할 수 있고, 엔티티에서 추가로 거른다.
- AM: [rlc_rx_am_entity::handle_pdu](https://gitlab.com/ocudu/ocudu/-/blob/ef6f83ce1c/lib/rlc/rlc_rx_am_entity.cpp#L76)는 빈 입력 검사를 거쳐 D/C를 분기(:87)한다. data는 `handle_data_pdu`(:108) → reader(:126) → payload 검사(:133) → window/poll/재조립 처리다.
- AM control: 같은 파일의 `handle_control_pdu`(:96) → fresh STATUS 객체(:99) → `unpack`(:100) → status handler(:102). 성공 후 [rlc_tx_am_entity::on_status_pdu :657 / handle_status_pdu :666](https://gitlab.com/ocudu/ocudu/-/blob/ef6f83ce1c/lib/rlc/rlc_tx_am_entity.cpp#L657)에서 실행기/송신 상태와 연결된다.

W2 하니스는 위 세 reader/unpack까지만 호출한다. socket, RRC, timer, RX/TX window, 재조립 엔티티를 만들지 않는다. 단, `byte_buffer` 할당기와 `ocudulog` 등 OCUDU 지원 라이브러리는 필요하다. “상태 없는 파서”는 라이브러리 의존성이 없다는 뜻이 아니다.

## 3. 반환값과 입력 경계

| 관찰 | 하니스 처리 |
|---|---|
| `false` | 일반적인 parse 거부. assert/crash로 바꾸지 않고 입력 처리를 종료 |
| 빈 입력/잘린 SN·SO·NACK 확장 | raw bytes 그대로 parser에 전달. 내부 길이 검사 경로를 유지 |
| reserved 값·잘못된 D/C/CPT | 하니스에서 미리 거르지 않음. 파서별 실제 동작 관찰 대상 |
| 부분적으로 채워진 header | 매 호출 `header{}` 초기화. 실패 결과를 다음 입력에 재사용하지 않음 |
| STATUS NACK vector | 매 호출 fresh 객체. 이전 입력의 ACK/NACK 상태가 남지 않음 |
| byte_buffer 생성 실패 | `expected` 확인 후 반환하여 `.value()`의 잘못된 사용 방지 |

`rlc_am_status_pdu::is_control_pdu()`는 첫 바이트를 직접 읽으므로 빈 입력용 독립 entry로 쓰지 않는다. STATUS 하니스는 최소 길이를 먼저 검사하는 `unpack()`을 직접 호출한다. AM data reader는 D/C를 읽지만 control을 자체적으로 거부하는 별도 검사 없이 진행하므로 “data entry에 D/C=0이면 반드시 false”를 oracle로 쓰지 않는다.

표준은 R bit를 수신 시 무시하도록 정하지만 고정 구현은 일부 R bit를 검사한다. 파서가 받아들인 입력과 표준에 맞는 PDU를 같은 의미로 기록하지 않는다. 위 사항은 코드 관찰이며 메모리 오류나 취약점 판정이 아니다.

## 4. 기존 단위 테스트와 W2 소스

기준 벡터의 원본은 [rlc_um_pdu_test.cpp](https://gitlab.com/ocudu/ocudu/-/blob/ef6f83ce1c/tests/unittests/rlc/rlc_um_pdu_test.cpp), [rlc_am_pdu_test.cpp](https://gitlab.com/ocudu/ocudu/-/blob/ef6f83ce1c/tests/unittests/rlc/rlc_am_pdu_test.cpp)다. RLC schema 검사는 이들의 알려진 header 값과 짧은 합성 payload를 대조한다. 단위 테스트 전체 실행을 주장하지 않는다.

[하니스 안내](../../harness/rlc/README.md)에 6개 target과 재검증 명령을 정리했다. UM/AM data는 inline 코드가 wrapper와 함께 계측되고, STATUS는 실제 `rlc_am_pdu.cpp`를 RLC 전용 계측 library로 빌드하도록 CMake에 명시했다. `ocudu_rlc`를 동시에 링크하면 같은 심볼이 중복되므로 함께 링크하지 않는다.

## 5. 실행 확인 범위

2026-10-10 이 호스트에서는 Apple Clang 17로 6개 target 조합 및 out-of-line STATUS source의 C++17 문법 검사만 통과했다. CMake/libFuzzer runtime이 없고 원본 support 코드에도 Linux 의존성이 있어 링크·ASan/UBSan 실행·coverage·E2E는 미검증이다. 인프라 담당의 Linux 환경과 고정 submodule 통합 후 W3 실행 기준을 확인해야 한다.
