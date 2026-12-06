# harness/rlc/am_rx — 단일 PDU RLC AM RX 엔티티 하니스

작성: 인프라 (going-deeper (b), 트랙 ② 단일 PDU 심화). **리뷰: RLC (harness/rlc 주인).**
대상: OCUDU `ef6f83ce` 원본 핀(수정 없음). 상태: 비공식. `targets.json`, 공식 실험, 기본 빌드, `r3_rlc_fuzzers`에 넣지 않는다.
줄 번호는 `third_party/ocudu/` 기준이다.

## 무엇

RLC AM PDU 1개(data 또는 control)를 파서가 아니라 실제 수신 진입 함수 `rlc_rx_am_entity::handle_pdu`
(`lib/rlc/rlc_rx_am_entity.cpp:76`)에 넣는다. 그 뒤 시간을 흘려 t-Reassembly와 t-StatusProhibit 만료까지 실행한다.
기존 `rlc_am_data_*`·`rlc_am_status_*` 하니스는 파서 함수만 부른다. UM 쪽 같은 계열은 `rlc_um_rx_sn12_fuzzer`(PR #65)다.

입력은 PDU 1개의 원시 바이트다(계약 H2). 첫 비트(D/C)는 PDU 자체의 필드이고, 하니스가 붙인 선택 바이트가 아니다.

## 타깃 2개

같은 소스(`rlc_am_rx_fuzzer.cpp`)에서 `R3_RLC_SN_BITS`만 바꿔 만든다. 둘 다 gNB가 실제로 쓰는 기본 설정이다.

| 바이너리 | 베어러 | SN | t-Reassembly | t-StatusProhibit | 세그먼트 풀 | 근거 |
|---|---|---|---|---|---|---|
| `rlc_am_rx_sn18_fuzzer` | DRB AM 기본 (5QI 4·5·6·8·72·73·74·76) | 18비트 | 80 ms | 10 ms | DRB (2048×256) | `include/ocudu/du/du_high/du_qos_config_helpers.h:129-132` (5QI 4) |
| `rlc_am_rx_sn12_fuzzer` | SRB1/2 기본 | 12비트 | 35 ms | 0 (타이머 안 씀) | SRB (2048×8) | `include/ocudu/rlc/rlc_srb_config_factory.h:35-38` |

`max_sn_per_status`는 두 기본 설정처럼 비워 둔다. 풀은 gNB처럼 베어러 종류로 고른다(`lib/rlc/rlc_factory.cpp:64`).
다른 기본 AM DRB는 t-Reassembly만 다르다: 5QI 9·10·69·70은 20 ms(`du_qos_config_helpers.h:429` 등), 5QI 71은 40 ms(`:209`).
metrics 주기는 둘 다 0이다(SRB 기본값. DRB에서는 RLC metrics 보고를 끈 배포에 해당).

## TX 대역

gNB에서 AM 베어러의 RX와 TX는 항상 연결돼 있다(`lib/rlc/rlc_am_entity.h` 생성자). 이 하니스는 TX 엔티티를 만들지 않고,
TX가 RX에 대해 하는 일만 하는 작은 대역(`tx_stand_in`, `transmit_opportunity`)을 둔다.

| 방향 | 실제 TX | 대역 |
|---|---|---|
| RX → TX `on_status_pdu` (`rlc_rx_am_entity.cpp:102`) | STATUS를 받아 재전송 큐를 다룸 | ACK_SN과 NACK 필드를 모두 읽기만 함 |
| RX → TX `on_status_report_changed` (`:681`) | 버퍼 상태 갱신을 예약 | 아무것도 안 함(아래 전송 기회에서 처리) |
| TX → RX 전송 기회 (`lib/rlc/rlc_tx_am_entity.cpp:168-183, :1074-1075`) | 두 경로가 따로 있음. 버퍼 상태 계산: `status_report_required()`이면 길이 조회(`:1074-1075`). MAC이 PDU를 요청할 때: `get_status_pdu()` → 안 맞으면 `trim` → `pack`(`:168-183`) | 두 경로를 한 전송 기회 안에서 차례로 실행. grant는 RX가 보고한 길이와 **정확히 같은 크기의 힙 버퍼**(최소 3바이트) |

RX→TX 포인터 두 개는 기본값이 nullptr이고 검사 없이 호출된다(`rlc_rx_am_entity.h:84-86`). 그래서 반드시 연결한다.
`pack`은 버퍼 크기를 검사하지 않고 쓴다(`lib/rlc/rlc_am_pdu.cpp:412-466, :469-525`). grant를 보고된 길이에 딱 맞추면,
`pack`이 `get_packed_size()`보다 많이 쓸 때 ASan이 잡는다. 보고 길이와 실제 크기가 같으므로 `trim`은 실행되지 않는다.
TX의 STATUS 처리(`handle_status_pdu`, 재전송)는 이 하니스의 범위가 아니다.

## 시간 진행

PDU를 넣은 뒤 `t_reassembly + t_status_prohibit + 1` ms를 흘린다(sn18: 91 ms, sn12: 36 ms).
매 ms마다 `tick()` → 대기 작업 실행 → 전송 기회 순서다. "UE가 PDU 하나를 보내고 더 보내지 않은" 상황이다.
모든 입력이 같은 시간을 받는다.

## valid ratio (H10)

`handle_pdu`는 반환값이 없어서 하니스가 먼저 판정한다. 엔티티가 그 PDU에 쓸 파서와 같은 것을 쓴다.
control PDU는 `rlc_am_status_pdu::unpack`, data PDU는 `rlc_am_read_data_pdu_header`, 빈 입력은 거부다.
기존 파서 하니스 두 종류와 뜻이 같다. 판정이 거부여도 PDU는 엔티티에 넣는다(gNB도 엔티티 안에서 버린다).

## 입력 사이 상태 (H4)

| 객체 | 수명 | 다음 입력에 남는 것 |
|---|---|---|
| RX 엔티티, 가짜 상위 계층, TX 대역, metrics collector | 입력마다 새로 | 없음 |
| 세그먼트 풀 | 프로세스당 1개 | 없음. 엔티티가 사라질 때 창이 슬롯 값을 지우고 반납함 |
| `timer_manager`, `manual_task_worker` | 프로세스당 1개 | 프로토콜 상태 없음. 내부 큐·deque 상태는 남음(PR #65와 같음) |
| null pcap | 프로세스당 1개 | 없음 |

입력 끝에서 엔티티 `stop()` → 소멸 → `tick()` 1회 → 대기 작업 실행 순서로 정리한다.
`get_status_pdu()`는 엔티티를 캡처한 작업을 예약하므로(`rlc_rx_am_entity.cpp:657`), 전송 기회마다 바로 대기 작업을 실행한다.

## 빌드 · 실행

```bash
# 기본 빌드에는 들어가지 않는다. 로컬 레이어로 지정한다 (#66 um_rx_timer_fix와 같은 방식).
OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/am_rx BUILD_DIR=build/am-rx-fuzz ./scripts/build.sh
OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/am_rx BUILD_MODE=coverage BUILD_DIR=build/am-rx-coverage ./scripts/build.sh

# 시드: data 시드와 STATUS 시드를 합친다 (control 분기는 STATUS 시드가 있어야 처음부터 닿는다).
for sn in 12 18; do d=/tmp/am-rx-seeds/rlc_am_rx_sn${sn}_fuzzer; mkdir -p $d
  cp corpus/rlc/rlc_am_data_sn${sn}_fuzzer/* $d/
  for f in corpus/rlc/rlc_am_status_sn${sn}_fuzzer/*; do cp $f $d/status_$(basename $f); done; done

# manifest의 layer가 extra:am_rx라서 러너에는 --seed-dir을 준다.
python3 runner/run.py --build-dir build/am-rx-fuzz --targets rlc_am_rx_sn12_fuzzer rlc_am_rx_sn18_fuzzer \
  --time 60 --seed-dir /tmp/am-rx-seeds --timeout 5 --rss-limit-mb 2048 --max-len 4096 --libfuzzer-arg=-len_control=100
```

## 측정 결과 (비공식, 공식 Docker 머신, 2026-11-16~17, main `f74d43b` + 이 폴더)

| 항목 | `rlc_am_rx_sn12_fuzzer` | `rlc_am_rx_sn18_fuzzer` |
|---|---|---|
| 시드 + 확인용 입력 실행 | 31개 모두 정상 종료, sanitizer 보고 0 | 32개 모두 정상 종료, sanitizer 보고 0 |
| 입력 사이 상태 ① 닿은 코드 집합 | 한 프로세스(입력 29개 ×1, ×2500)와 입력마다 새 프로세스를 비교: 빠진 PC 0, 추가 PC 14·21개는 모두 `lib/rlc` 밖(1회 초기화 분기, `timer_manager`의 큐·deque, byte_buffer 풀) | 입력 30개, 결과 같음 |
| 입력 사이 상태 ② 실행 횟수 | coverage 빌드, `lib/rlc` 코드 구역 1515개. 순서쌍 961개에서 횟수가 정확히 더해짐(프로세스당 1회인 풀 생성만 예외). 1000/2000/3000회 반복에서 정확히 비례. 타이머 만료 횟수도 비례 | 순서쌍 1024개, 결과 같음 |
| 입력당 비용 (ASan 빌드) | 시드 평균 37 µs, SN=2047 0.6 ms | 시드 평균 51 µs, **SN=131071 17.6 ms** |
| 60초 퍼징 (M4와 같은 libFuzzer 설정, seed 1, 4개 동시) | 14,894 exec/s, findings 0 | **834 exec/s**, findings 0 |
| llvm-cov `rlc_rx_am_entity.cpp` (60초 corpus) | 357/514줄, 함수 18/21, 분기 115/254 | 370/514줄, 함수 21/21, 분기 116/254 |
| 600초 × 3회 (같은 libFuzzer 설정, seed 1000/1001000/2001000, 4개 동시, 이 폴더를 넣은 커밋 `60e7a6a` 빌드) | findings 0. exec/s 16,523 / 15,469 / 17,421, 실행 수 928만~1,046만 | findings 0. exec/s **578 / 478 / 441**, 실행 수 26만~35만 |
| llvm-cov `rlc_rx_am_entity.cpp` (600초 corpus 3벌) | 3회 모두 357/514줄. 안 닿은 줄 집합이 60초 corpus와 같음 | 3회 모두 370/514줄. 안 닿은 줄 집합이 60초 corpus와 같음 |
| 메모리 (ASan quarantine 끔) | 9.3만·93만·279만 회 실행의 최대 RSS 103·103·103 MB | 9.3만·93만·279만 회(SN 최댓값 입력 제외) 103·103·103 MB. SN 최댓값 입력만 300·3000회: 102·103 MB |

- 60초 실행에서 파서 하니스는 `rlc_am_data_sn12_fuzzer` 414,253 exec/s, `rlc_am_data_sn18_fuzzer` 394,129 exec/s였다.
  600초 3회에서는 각각 434,673~443,503, 415,764~419,291 exec/s였다.
- sn12에서 안 닿은 함수 3개는 t-StatusProhibit 관련이다(SRB 설정은 이 타이머를 쓰지 않음).
- 시드만 실행하면 320/514(sn12), 333/514(sn18)다. 60초 corpus를 두 번 만들어 재생했을 때 안 닿은 줄 집합이 같았다.
- 600초 corpus의 `lib/rlc` 전체는 717/2127줄(sn12), 739/2127줄(sn18)이고 `runner/coverage.py`로 재도 같다.
  분기는 3회 가운데 한 번이 나머지와 1개 다르다(`lib/rlc` 안에서는 `rlc_am_pdu.cpp`뿐이고 줄 수는 같다).
  STATUS NACK 병합 코드에서 `:92` 조건의 거짓 쪽(sn12, 2회만 닿음)과 `:35` 조건의 거짓 쪽(sn18, 1회만 닿음)이다.
- sn12의 libFuzzer cov는 26만·52만 회 시점에 838~841이고, 67만~288만 회 사이에 860 이상이 되어 866~867에서 끝난다.
  3회 모두 1,024바이트 이상인 입력이 corpus에 처음 들어온 뒤(76만 / 287만 / 61만 회)에 860에 닿았다(82만 / 288만 / 67만 회).
  60초 corpus(약 90만 회)에는 그런 입력이 없고 cov는 841이다.
- 60초 corpus와 비교하면 600초 corpus 3벌에서 늘어난 줄은 `lib/rlc` 밖에만 있다
  (`lib/support/byte_buffer.cpp` 103 → 122줄, `byte_buffer_segment_list.h` 55 → 57줄).
- 집합 비교의 입력 수가 실행 수보다 2개 적은 것은 0바이트 입력 2개(`empty`, `status_empty`)를 libFuzzer merge가 건너뛰기 때문이다.
- 확인용 입력은 시드에 없는 경로용으로 직접 만든 8개다(SN≥1 full SDU, 세그먼트 3종, 폴링, 창 끝, 창 밖). 레포에는 넣지 않았다.

## 한계

- PDU 1개로는 앞 PDU가 남긴 상태가 필요한 곳에 닿지 않는다: 세그먼트 겹침 처리(`:406-472`), 중복 폐기(`:165-168`),
  타이머가 도는 중의 정지 판단(`:281-297`), 만료 뒤 재시작(`:741-745`) 등. 다중 PDU 하니스(#71 계열)의 몫이다.
- `rlc_am_status_pdu::trim`은 실행되지 않는다(grant가 보고 길이와 같음).
- sn18은 입력당 비용이 SN 값에 비례한다. STATUS 보고를 만들 때 `RX_Next`부터 SN을 하나씩 보기 때문이다
  (`:569-579`, 창 크기 131072). gNB 기본 설정이 `max_sn_per_status`를 비워 두므로 하니스도 그대로 둔다.
- sn18은 600초에 26만~35만 회를 실행했다(sn12는 928만~1,046만 회). 최종 corpus에 1,024바이트 이상인 입력이 없다
  (가장 큰 입력 209~805바이트. libFuzzer의 길이 상한은 1330~2886까지 올라갔다). `byte_buffer.cpp`는 103/551줄이다(sn12는 122/551줄).
  1 kB 이상 입력이 없는 것이 실행 수가 적어서인지는 확인하지 않았다. `lib/rlc`에서 닿은 줄 수는 60초와 600초 3회가 같다(739/2127).
- 세그먼트 풀과 byte_buffer 풀은 미리 할당한 메모리를 재사용한다. 풀 안에서의 잘못된 접근은 ASan이 보지 못한다(코드 읽기 추론).
- 전체 coverage %는 분모가 달라서(이 하니스는 `ocudu_rlc`를 링크) 파서 하니스나 M4 숫자와 직접 비교하지 않는다.
