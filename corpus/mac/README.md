# MAC 시드 — `mac_ul_sch_pdu_fuzzer/` (논리 타깃 `mac_ul_sch`)

D18④ 위치. 시드 폴더 안에는 입력 파일만 둔다(README는 여기). 러너는 `corpus/mac/mac_ul_sch_pdu_fuzzer/`를 먼저 찾고, baseline·FA 두 arm과 모든 rep에 같은 스냅샷을 준다(#25).

- 생성: `python3 mutation/mac/tools/gen_mac_seeds.py <out>` (TS 38.321 §6.1.2 subheader 규칙으로 만든 합성 PDU)
- 구성(13개, 총 73B): CCCH(LCID 0·52) · 가변 SDU(F=0/1) · BSR 4종(short·short trunc·long·long trunc) · 고정 CE(SE-PHR·C-RNTI·TA report) · padding · 다중 subPDU
- **제외**: `edge_long_bsr_l0` (`3E 00`) — 알려진 크래시 MAC-LBSR-A(`ul_bsr.cpp:89`) 입력이라 시드에서 뺌. 시드가 크래시를 내면 skip OFF 빌드에서 캠페인이 즉시 멈춰 비교가 오염됨. 경계 입력 자체는 생성기에 남아 있음(재현·triage용).
- 알려진 크래시 입력(`3E 00`·`3C 00`·`3E 00 38`)은 시드에 넣지 않는다.
