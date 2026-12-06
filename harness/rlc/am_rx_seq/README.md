# harness/rlc/am_rx_seq — 다중 PDU AM RX 재조립 + STATUS 하니스

작성: MAC (going-deeper / M5). **리뷰: RLC (harness/rlc 소유자).** 대상: OCUDU `ef6f83ce1c` 원본 핀.
`um_rx_seq`의 형제 — 같은 TLV 시퀀스 프레이밍, AM RX 엔티티(STATUS 생성 + status-prohibit 타이머) 대상.

## um_rx_seq와의 차이
- 엔티티에 **가짜 TX(status handler+notifier) 필수** — 없으면 STATUS 경로 null 역참조.
- 새 이벤트 **STATUS**: `get_status_pdu()` 호출 → NACK/ACK 생성 구동(O2가 여기).
- 타이머 2개(reassembly + status-prohibit)를 TIME이 진행.
- **O2 오라클**: 생성된 각 NACK의 `so_start ≤ so_end` 검사(`has_so`인 경우) → 위반 시 `abort()`.
  OCUDU 자체 assert(`rlc_rx_am_entity.cpp:608`)는 ASSERT_LEVEL=NONE이라 꺼져 있어, 하니스가 대신 검사.

## 이벤트 프레이밍 (TLV)
| type | 이벤트 |
|---|---|
| 홀수 | PDU (D/C 비트로 data/control 분기) |
| 짝수 & bit1 | STATUS (get_status_pdu 가져가기) |
| 짝수 & !bit1 | TIME (content[0]=ms) |

## 빌드 · 실행 (repo 루트)
```bash
OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/am_rx_seq ./scripts/build.sh      # sn12 + sn18 등록
python3 harness/rlc/am_rx_seq/am_tlv_seed_gen.py corpus/rlc/rlc_am_rx_seq_sn12_fuzzer
build/fuzz/harnesses/rlc_am_rx_seq_sn12_fuzzer corpus/rlc/rlc_am_rx_seq_sn12_fuzzer -max_len=2048
```

## 검증 (클라우드)
- 컴파일·링크(sn12/sn18), 비-O2 시드 오탐 0.
- **O2 오라클 작동**: SO 16비트 겹침 시드에서 NACK `so_start>so_end` 탐지 → abort. 퍼저가 벤치 시드에서 **~20초 내 자동 발견**.

## O2 skip (신규 버그 사냥용)
O2는 알려진 관찰이라 캠페인을 금방 지배한다. 신규 버그를 찾으려면 O2 abort를 끈다:
```bash
# CMakeLists의 DEFINITIONS에 RLC_AM_SKIP_KNOWN_O2 추가해서 빌드하거나,
# dedup(stack_hash)이 O2 abort 1개로 접으므로 fork 모드로 그냥 돌려도 됨
```

## triage 선 (MAC 규율)
O2 탐지 = ①발견 ②재현(결정적)까지. SO 16비트 겹침이 원인 입구. ④도달성 ⑤影響은 미확정 — 넘지 않음.

## 파일
- `rlc_am_rx_seq_fuzzer.cpp` — AM RX 시퀀스 하니스 + STATUS 이벤트 + NACK 오라클.
- `CMakeLists.txt` — sn12/sn18 타깃(EXTRA_LAYERS).
- `am_tlv_seed_gen.py` — 시나리오 → TLV 시드(o2_so_wrap 포함).
