# harness/rlc/um_rx_seq — multi-PDU RLC UM RX reassembly harness

작성: MAC (going-deeper b2 / M5 상태 하니스). **리뷰: RLC (harness/rlc 소유자).**
대상: OCUDU `ef6f83ce1c` 원본 핀. 상태: 제안 — targets.json 등록·이름은 팀 합의 필요.

## 왜

기존 RLC 하니스는 전부 단일 PDU다(PDU 1개 → 파서/엔티티 1회). `rlc_rx_um_entity`의 재조립 로직은
**여러 PDU에 걸쳐 상태가 쌓여야** 열리므로 단일 PDU로는 구조적으로 못 닿는다. 단일 PDU를 전수로 넣어도
`rlc_rx_um_entity.cpp` 줄 커버리지는 192/314에서 포화한다(인프라 #65 퍼징과 동일). 이 하니스는 **PDU + 시간
이벤트 시퀀스**를 주입해 겹침 처리·윈도 이동·타이머 실행 중 분기·만료 재시작까지 도달한다.

인프라 #65(`rlc_um_rx_fuzzer.cpp`, 단일 PDU 엔티티 하니스)의 객체 생명주기를 템플릿으로 하되 **독립 파일**이다
(#65 머지에 의존하지 않음). main의 인프라(`fuzz_support.h`, `ocudu_fuzz_add_harness`, `harness_common.h`)만 쓴다.

## 입력 프레이밍 (설계 [2])

libFuzzer 블롭 하나 = 이벤트 목록. 각 이벤트 = `[type:1][len:1][content:len]` (TLV).

| type & 1 | 이벤트 | content |
|---|---|---|
| 1 | PDU | 원시 RLC UM data PDU 바이트 → `handle_pdu()` |
| 0 | TIME | `content[0]` = 진행할 ms (빈 경우 0) |

깨짐 내성: 모르는 type은 `type&1`로 접고, `len`이 남은 바이트보다 크면 클램프. → 변이된 입력 대부분이
유효 시퀀스로 해석된다. 바이트 변이(자르기·이어붙이기)가 곧 이벤트 추가·삭제·순서 변경이 된다.

## 결정된 설계 (MAC/multi-pdu-reassembly-design)

| # | 항목 | 결정 |
|---|---|---|
| 1 | 대상 | 원본 핀 (O1은 #66에서 수정, 공식 핀엔 미적용) |
| 2 | 프레이밍 | TLV, 길이 1바이트, 깨짐 내성 2규칙 |
| 3 | 이벤트 | PDU(0x01)·TIME(0x02). v1 UM만; STATUS는 AM 단계 |
| 4 | 상한 | 이벤트 ≤32 / `-max_len=2048` / TIME ≤100ms / 전체 ≤300ms (국면2 계약) |
| 5 | 리셋 | 시퀀스당 엔티티 1개, 무거운 객체(timer_manager·풀·worker) 공유, 파괴 후 flush |
| 6 | 오라클 | ASan/UBSan + 거친 불변식(전달 ≤ 투입 바이트) `abort()` → v1.2 파이프라인. `RLC_SEQ_SKIP_KNOWN`으로 아는 동작 차단 |
| 7 | 바이너리 | 설정별 분리. v1 = sn12만. 이름 `rlc_um_rx_seq_sn12_fuzzer` (D19 `_fuzzer`와 충돌 없음, #65 `rlc_um_rx_sn12_fuzzer`와 `_seq`로 구분) |
| 9 | 지표 | `rlc_rx_um_entity.cpp` 줄·분기 커버리지. 도달 불가 줄은 분모 제외 |

## 빌드 · 실행

```bash
# 빌드 (로컬 실험 레이어, 공유 CMake 무수정 — #66 um_rx_timer_fix와 동일 방식)
OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/um_rx_seq ./scripts/build.sh      # BUILD_MODE=fuzz (기본)
# 시드 생성
python3 harness/rlc/um_rx_seq/tlv_seed_gen.py corpus/rlc/rlc_um_rx_seq_sn12_fuzzer
# 퍼징
build/fuzz/harnesses/rlc_um_rx_seq_sn12_fuzzer corpus/rlc/rlc_um_rx_seq_sn12_fuzzer -max_len=2048
# 줄 커버리지 측정은 BUILD_MODE=coverage 빌드에 corpus 재생 → llvm-cov
```

## 검증 결과 (이 세션, 클라우드 샌드박스, 2026-11-16)

| 실행 | 줄 | 분기 | exec/s | 크래시 |
|---|---|---|---|---|
| 단일 PDU 상한 (인프라 #65) | 192/314 | 65/142 | 307K | — |
| seq, 수제 시드만 (퍼징 X) | 261/314 | 108/142 | — | — |
| seq, **빈 시드** 120s | **274/314** | 111/142 | 9.5K | **0** |
| seq, 시드 120s | **280/314** | 120/142 | 8.5K | **0** |

- **빈 시드로도 274줄** (단일 PDU 192 대비 +82, 시드를 주면 280줄 = +88) → 퍼저가 다중 PDU 상태를 **스스로 발견**. 하니스 설계의 핵심 증거.
- exec/s ~33배 느림(시간 tick 루프) → 상한(설계 4)과 비용 모델의 실측 근거.
- 신규 크래시 0 (2×120s). triage 사다리 ①에서 정지.
- 리셋 누수 없음: 순서(순방향=역순=격리)·반복(1회=2000회) 커버리지 동일, 10M 실행 RSS 고정.
- **§4 정정:** 퍼저가 232-233(t-Reassembly 조건, O1 계열)을 열어 시퀀스 상한이 278→**최소 280**. 이 줄은
  SN 랩어라운드 시퀀스로 원본 핀에서도 도달 가능(= 구조적 데드 아님). O1 줄 중 258-259·497-498만 여전히 미도달.

## 관찰 (크래시 아님 — 분석 문서 §5, 사다리 ①)

- **O2 (미확정):** SO가 16비트 끝(0xFFFE/0xFFFF)을 넘으면 겹친 세그먼트 저장, AM이 `so_start>so_end` NACK 생성.
  `ASSERT_LEVEL=NONE`이라 내부 assert가 꺼져 조용히 통과. v1 오라클은 바깥 표면만 보므로 미포착 — AM 단계에서
  NACK 속성 검사 추가 예정.
- O1은 #66에서 처리됨. O3/O4는 분석 문서 참조.

## 등록 제안 (팀 합의 필요)

- **targets.json:** 인프라 #65와 같이 **등록하지 않음**(going-deeper 실험 하니스는 공식 실험에서 제외)을 제안. 또는
  별도 비교축으로 넣을지 평가·총괄 판단.
- **이름:** `rlc_um_rx_seq_sn12_fuzzer`. 형제 바이너리 `rlc_um_rx_seq_sn6_fuzzer`(sn6)로 복제 예정.
- **CMake:** 현재 `OCUDU_FUZZ_EXTRA_LAYERS` 로컬 레이어. 기본 빌드/매니페스트 편입은 RLC 결정.
- **#65와의 충돌:** 공유 파일 무수정이라 충돌 없음. #65가 머지되면 `rlc_um_rx_*` 이름군 아래에 나란히 놓임.

## 열린 질문

1. count_input(유효율) 정의 — 시퀀스는 "PDU ≥1개 헤더 파싱 성공"을 accepted로 제안. 단일 PDU 하니스와 의미 정합 확인 필요 (평가).
2. 오라클을 `ASSERT_LEVEL=NONE` 그대로 둘지, assert 켠 NORMAL 바이너리 분리할지 (인프라·총괄).
3. O2·O3·O4를 누가 볼지. O2는 NACK 속성 검사로 격상 가능 (RLC·총괄).
4. AM 확장(sn12/sn18 + STATUS 이벤트) 착수 시점.
5. tick과 "대기 작업 실행" 분리 여부 — AM `:702-709`(만료와 핸들러 사이 PDU) 도달에 필요할 수 있음.
