# harness/mac/ul_rx — 단일 PDU MAC UL 수신 하니스

작성: 인프라 (going-deeper (b), 트랙 ② 단일 PDU 심화). **리뷰: MAC (harness/mac 주인).**
대상: OCUDU `ef6f83ce` 원본 핀(수정 없음). 상태: 비공식. `targets.json`, 공식 실험, 기본 빌드에 넣지 않는다.
줄 번호는 `third_party/ocudu/` 기준이다.

## 무엇

UL-SCH MAC PDU 1개를 파서가 아니라 실제 수신 진입 함수 `mac_ul_processor::handle_rx_data_indication`
(`lib/mac/mac_ul/mac_ul_processor.cpp:108`)에 넣는다. 거기서 빈 PDU 검사(`:111`)와 UE executor 홉(`:125`)을 거쳐
`pdu_rx_handler::handle_rx_pdu`(`lib/mac/mac_ul/pdu_rx_handler.cpp:74`)로 들어가고, PDU를 unpack한 뒤 subPDU마다
SDU 전달·CE 처리를 한다. 기존 `mac_ul_sch_pdu_fuzzer`는 파서 `mac_ul_sch_pdu::unpack`과 CE 디코더만 부른다.

입력은 PDU 1개의 원시 바이트다(계약 H2). 어느 UE로 온 PDU인지는 입력에 넣을 수 없으므로(선택 바이트 금지) 바이너리로 나눈다.

## 타깃 3개

같은 소스(`mac_ul_rx_fuzzer.cpp`)에서 `MAC_UL_RX_MODE`만 바꿔 만든다. PDU가 도착하는 RNTI(와 MsgA는 preamble)만 다르다.

| 바이너리 | MODE | PDU의 RNTI | 주로 닿는 곳 |
|---|---|---|---|
| `mac_ul_rx_ue_fuzzer` | 0 | 등록된 UE의 C-RNTI (0xc0de) | SDU→베어러(`handle_sdu`), BSR·PHR·TA→스케줄러(`handle_mac_ce`) |
| `mac_ul_rx_msg3_fuzzer` | 1 | MAC이 모르는 RNTI (0x4601, 4-step RACH Msg3) | UL-CCCH(`handle_ccch_msg`), C-RNTI CE(`handle_crnti_ce`), 폐기 경로 |
| `mac_ul_rx_msga_fuzzer` | 2 | RA-RNTI (0x0001) + preamble index 설정 (2-step RACH MsgA) | `handle_ccch_msg`의 MsgA 분기(`:351-372`) |

msga는 `handle_msga_ccch_sdu`가 TC-RNTI(0x4602)로 resolve하도록 스케줄러 대역을 두어, MsgA PUSCH의 성공 경로를 실행한다.
세 바이너리 모두 UE 1개를 프로세스당 1회 등록한다(C-RNTI 0xc0de, 베어러 LCID 0·1·2·4 = SRB0·1·2 + 첫 DRB,
`lib/du/du_high/du_manager`의 실제 생성·재설정 순서 기준).

## 진짜와 대역

| 구분 | 객체 |
|---|---|
| 진짜 | `mac_ul_processor`, `pdu_rx_handler`, `mac_ul_ue_manager`, `rnti_manager`(RNTI 표), CE 디코더(`decode_lbsr`·`decode_sbsr`·`decode_se_phr`·`decode_ta_report`·`decode_crnti_ce`) |
| 대역 | 스케줄러(CE 수신), DU 매니저(UL-CCCH 수신), RLC 베어러(SDU 수신), executor |

대역은 받은 필드와 바이트를 모두 읽어 `observe`한다(sanitizer가 값을 보게 함). `lib/scheduler`는 coverage 범위 밖이라
스케줄러 인터페이스에서 끊는다. 실제 gNB에서 UL-CCCH를 받은 DU는 새 UE를 만들고 메시지를 MAC에 돌려주는데
(`flush_ul_ccch_msg`), 그 되돌림은 입력마다 UE 생성이 필요해(H4 위반) 하지 않는다("한계" 참고).

## executor와 시간

`manual_task_worker`는 같은 스레드에서 `execute()`를 부르면 그 자리에서 실행한다(`manual_task_worker.h:26-33`).
그래서 `mac_ul_processor.cpp:125`의 executor 홉과 `handle_crnti_ce`의 C-RNTI CE defer(`pdu_rx_handler.cpp:492`)가
한 입력 안에서 함수 호출처럼 완결된다. 입력 끝에 `run_pending_tasks()`로 큐를 비운다. 수신 경로에 타이머가 없어서
`tick()`은 하지 않는다.

## valid ratio (H10)

`handle_rx_data_indication`은 반환값이 없어서 하니스가 먼저 판정한다. 엔티티가 그 PDU에 쓸 파서와 같은
`mac_ul_sch_pdu::unpack`을 쓴다(`pdu_rx_handler.cpp:85`). 빈 입력은 거부다 — processor가 빈 PDU를 핸들러 앞에서
버리기 때문이다(`:111`). **주의**: 파서 하니스는 `unpack(empty)`가 성공하므로 빈 입력을 valid로 세지만, 이 하니스는
빈 입력을 invalid로 센다. 그래서 두 하니스의 valid ratio를 비교할 때 빈 입력 처리 차이를 감안해야 한다.
판정과 무관하게 PDU는 진입 함수에 넣는다. `count_input`은 skip 여부와 상관없이 입력당 1회 부른다.

## 입력 사이 상태 (H4)

| 객체 | 수명 | 다음 입력에 남는 것 |
|---|---|---|
| `shared_state`(mac_ul_processor·UE 등록·대역·RNTI 표·worker·timer) | 프로세스당 1개, 소멸 안 함 | 수신 경로는 RNTI 표·UE 문맥을 읽기만 함(`pdu_rx_handler.cpp:81, :146, :479`). 프로토콜 상태 변화 없음 |
| PDU·context·디코드된 subPDU | 입력마다 지역 객체 | 없음 |
| 대역(스케줄러·DU·SDU sink) | 프로세스당 1개 | 아무것도 보관 안 함 |

UE를 한 번만 등록하고 고정한다. 수신 경로가 UE를 바꾸지 않으므로 입력마다 새로 만들 필요가 없다(실행 횟수로 확인, 아래).

## 알려진 crash (H7)

`decode_lbsr`가 빈 payload를 읽는 알려진 crash(MAC-LBSR-A `ul_bsr.cpp:89`, MAC-LBSR-B `:112`)가 수신 경로 안에 있다
(`pdu_rx_handler.cpp:265`, `:453`). **기본 빌드는 이것을 실제 경로로 재현한다**: ue는 `handle_rx_pdu → handle_mac_ce →
decode_lbsr`, msg3·msga는 C-RNTI CE(0xc0de)가 등록 UE로 resolve된 뒤 `handle_crnti_ce → handle_rx_subpdus →
handle_mac_ce → decode_lbsr`. triage의 stack_hash가 파서 하니스와 같다(A `df71831b104c7692`, B `4ba2809eae0703c8`; `known-hash-compare.log`).
`OCUDU_FUZZ_SKIP_KNOWN` 빌드에서만, 미리 unpack한 결과에 빈 LONG_BSR/LONG_TRUNC_BSR이 있으면 입력을 넣지 않는다
(기존 `mac_ul_sch_pdu_fuzzer.cpp:68-74`와 같은 CE 조건). 파서 하니스는 그 CE의 디코드 호출만 건너뛰지만,
실제 핸들러는 PDU를 한 번에 처리해서 한 호출만 외과적으로 건너뛸 수 없으므로 입력 전체를 건너뛴다. 그래서 msg3·msga에서
그 CE가 디코드 전에 폐기될 입력(안 터지는 입력)도 캠페인 빌드에서는 버려진다 — 보수적이지만 알려진 crash를 캠페인에
흘리지 않는 안전한 쪽을 택했다. 기본 빌드는 영향이 없다.

## 빌드 · 실행

```bash
# 기본 빌드에는 들어가지 않는다. 로컬 레이어로 지정한다.
OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/mac/ul_rx BUILD_DIR=build/mac-ul-rx-fuzz ./scripts/build.sh
# 캠페인(알려진 crash 너머 탐색): 두 arm과 같은 규칙으로 skip-known ON
OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/mac/ul_rx OCUDU_FUZZ_SKIP_KNOWN=1 BUILD_DIR=build/mac-ul-rx-fuzz ./scripts/build.sh
OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/mac/ul_rx OCUDU_FUZZ_SKIP_KNOWN=1 BUILD_MODE=coverage BUILD_DIR=build/mac-ul-rx-coverage ./scripts/build.sh

# 시드: MAC 파서 시드를 세 타깃에 그대로 쓴다.
for t in mac_ul_rx_ue_fuzzer mac_ul_rx_msg3_fuzzer mac_ul_rx_msga_fuzzer; do
  d=/tmp/mac-ul-rx-seeds/$t; mkdir -p $d; cp corpus/mac/mac_ul_sch_pdu_fuzzer/* $d/; done

# manifest의 layer가 extra:ul_rx라서 러너에는 --seed-dir을 준다.
python3 runner/run.py --build-dir build/mac-ul-rx-fuzz \
  --targets mac_ul_rx_ue_fuzzer mac_ul_rx_msg3_fuzzer mac_ul_rx_msga_fuzzer \
  --time 60 --seed-dir /tmp/mac-ul-rx-seeds --timeout 5 --rss-limit-mb 2048 --max-len 4096 --libfuzzer-arg=-len_control=100
```

## 측정 결과 (비공식, 공식 Docker 머신, 2026-11-17, main `f74d43b` + 이 폴더, 커밋 `374b302`)

| 항목 | `mac_ul_rx_ue_fuzzer` | `mac_ul_rx_msg3_fuzzer` | `mac_ul_rx_msga_fuzzer` |
|---|---|---|---|
| 시드 + 확인용 입력 실행 | 29개 정상, sanitizer 0 | 29개, 0 | 29개, 0 |
| 입력 사이 상태 ① 닿은 코드 집합 | 한 프로세스(×1, ×2500)와 입력마다 새 프로세스 비교: `lib/mac` 추가·누락 0 (하니스 static 가드·byte_buffer 풀만 밖에서 차이) | 같음 | 같음 |
| 입력 사이 상태 ② 실행 횟수 | coverage 빌드, `lib/mac` 구역 1188개. 순서쌍 841개 불일치는 전부 프로세스당 1회 UE 셋업(생성자·add_ue·addmod_bearers·config_applied, 기대 2 실제 1). 1000/2000/3000회 반복 선형성 불일치 0. 수신 경로 핸들러 진입 횟수 정확히 비례 | 같음 | 같음 |
| 메모리 (ASan quarantine 끔) | 8.7만·87만·261만 회 최대 RSS 101·102·102 MB | 101·102·102 MB | 101·102·102 MB |
| 600초 × 3회 (M4 설정) | findings 0. exec/s 47,427 / 49,065 / 51,143 | findings 0. exec/s 37,382 / 31,957 / 22,745 | findings 0. exec/s 30,150 / 30,399 / 33,737 |
| llvm-cov `lib/mac` (60초 corpus) | 471/988줄 | 603/988줄 | 612/988줄 |
| llvm-cov `pdu_rx_handler.cpp` (60초 corpus, 파일별 export) | 144/391줄 | 273/391줄 | 282/391줄 |

- 같은 60초 실행에서 파서 하니스 `mac_ul_sch_pdu_fuzzer`는 libFuzzer cov 241, findings 0이었다.
- 600초 × 3회에서 `lib/mac` 닿은 줄과 `pdu_rx_handler.cpp` 닿은 줄 집합이 60초 corpus와 3회 모두 같다(줄 수 lib/mac ue 471·msg3 603·msga 612, pdu_rx_handler 144·273·282; `stop3_summary.json`의 `diff vs rep0`가 fuzz60 포함 비교에서 빈 집합 — 집합 동일은 focus 기준 diff={}로, 줄 수는 60초 파일별 export 기준). 파서 하니스는 같은 600초 실행에서 exec/s 77,996~100,928, libFuzzer cov 241, findings 0이었다.
- libFuzzer cov(엣지)는 rep마다 1~2 흔들리지만(msg3 492/494/494) llvm-cov 줄 집합은 동일하다. 줄 기준으로 포화한다.
- msga가 MsgA 2-step RACH 성공 경로(`handle_ccch_msg:351-372`)에 닿는다. ue·msg3는 못 닿는다.
- 전체 coverage %는 분모가 달라서(이 하니스는 `ocudu_mac` 전체를 링크, `lib/mac` 988줄) 파서 하니스나 M4 숫자와
  직접 비교하지 않는다.

## 세 타깃이 못 닿는 줄 (단일 PDU의 한계, `lib/mac`)

| 파일 | 줄(세 타깃 모두 미도달) | 분류 |
|---|---|---|
| `pdu_rx_handler.cpp` | 43-53, 94-97, 388, 390-396 | 로그 (silence_loggers로 끔) |
| | 530-542 | pcap (null_mac_pcap) |
| | 365-370 | MsgA에서 TC-RNTI resolve 실패 분기 (대역이 항상 resolve하므로 미도달) |
| | 338-339, 381-383, 494-498, 518-519 | 방어 코드 (assert, append 실패, 큐 포화) |
| | 121-142, 407-439 | DU 되돌림(`push_ul_ccch_msg`·`handle_msg3_mac_ces`) — DU가 UE를 만든 뒤에만. 입력마다 UE 생성 필요 → H4 위반이라 안 함 |
| `mac_ul_processor.cpp` | 33-117, 130-131 | UE 수명 관리(add_ue·addmod·remove 코루틴) + 큐 포화 실패. 수신 PDU로 실행 안 됨 |
| `mac_ul_ue_manager.cpp` | 23-95 | UE 수명 관리(remove_ue·remove_bearers·설정 적용 분기). 수신 PDU로 실행 안 됨 |
| `ul_bsr.cpp` | 152-182 | `buff_size_field_to_bytes` — 스케줄러가 부르는 함수. 수신 경로 밖 |
| `mac_ul_sch_pdu.cpp` | 11-14, 20-21, 91-94 | 미사용 오버로드 / 빈 subPDU 드문 분기 / 4096 subPDU 한계(max_len 4096으로 도달 불가) |

[추론] 위 줄은 분류상 모두 설계상 범위 밖으로 판단된다 — 단일 PDU로 닿을 수 있는데 퍼저가 못 찾은 줄은 찾지 못했고(MsgA는 msga 바이너리로 닿게 함), 근거는 줄 집합이 60초·600초 3회 같다는 측정과 이 분류다. 표의 범위는 함수·구역 단위 묶음이라 중간에 커버된 줄이 섞여 있다(정확한 미도달 줄은 `gap-classify.log`).

## 한계

- PDU 1개로는 DU가 UE를 만든 뒤 돌려주는 경로(`push_ul_ccch_msg`, `handle_msg3_mac_ces`)에 닿지 않는다.
  입력마다 UE 생성·삭제가 필요해 H4가 깨지기 때문이다. 다중 PDU·UE 수명 하니스의 몫이다.
- 스케줄러·DU·RLC 자체 처리, UE 생성 뒤 flush, executor 간 동시 실행 경합은 범위 밖이다. 단일 스레드로 직렬화한다.
- MsgA의 TC-RNTI resolve 실패 분기(`:365-370`)는 대역이 항상 resolve하므로 닿지 않는다.
- skip-known 빌드는 안전을 위해 보수적으로 입력 전체를 건너뛴다(위 H7).
- byte_buffer 풀 안에서의 잘못된 접근은 ASan이 보지 못한다(코드 읽기 추론).
