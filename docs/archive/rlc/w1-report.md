# R3 · W1 보고 (10/05)

작성: 2026-10-10 · 담당: R3 (@wjdalswl)

## 이번 주 목표와 결과

- R1 후보 진입점을 `OCUDU dev@ef6f83ce1c` 실제 소스로 인수 검토했다. UM data, AM data, AM STATUS의 함수 signature, SN 설정, 실제 수신 호출자를 [진입점 문서](../../reports/rlc-entrypoints.md)에 정리했다.
- TS 38.322 V18.2.0의 UM/AM data·STATUS 형식, SI/SN/SO, ACK/NACK와 E1/E2/E3, reserved 처리, 상태/재조립 관련 핵심 절을 [표준 독해 문서](../../reports/rlc-ts38322-notes.md)에 정리했다.
- UM6/12와 AM data12/18, AM STATUS12/18을 별도 profile로 준비했다. SN 폭은 PDU의 wire 필드가 아니라 별도 설정이다.

## 근거와 검증

- OCUDU 원본 위치와 revision은 진입점 문서에 링크했다. upstream 수정 없음.
- 표준은 공식 ETSI PDF의 본문/도식 텍스트로 확인했다. PDF 이미지 직접 검토 완료로 기록하지 않았다.
- 표준 노트의 합성 wire 예시 12개를 A-03 schema에 대조해 header 길이·필드값·NACK 수 일치를 확인했다.
- 파서만 분석했으며 재조립·RX/TX window·통신 재현·취약점 발견을 주장하지 않는다.

## 체크 제안

- [x] RLC 진입점 인수(R1 파악분의 소스 검증)
- [x] TS 38.322 핵심 절 독해 및 검토 기록

위 체크는 R3의 증거 목록이다. 공식 팀 마일스톤이나 노션 checkbox를 변경한 기록이 아니다. 실제 R1 구두/리뷰 승인을 받았다는 뜻도 아니다.

## W2 인계

A-03 wire schema, R4 config entry 인계안, 공통 mutation API의 RLC 적용 검토, raw PDU 하니스 6종을 준비한다. 공통 P4/P5 결정과 인프라 등록은 각 주인의 작업으로 남긴다.
