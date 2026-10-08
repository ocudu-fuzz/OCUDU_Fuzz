# 최종 보고서 뼈대 (12/7 기준)

M6 산출물을 꽂아 넣을 자리를 미리 구성 — 중간발표 슬라이드 구조와 대칭.

## 1. 서론
연구 질문: 5G NR 하위계층에서 field-aware + state/config-aware fuzzing이 random mutation 대비 얼마나 효과적인가, 기존 오픈소스 테스트가 놓치는 취약점을 얼마나 찾아내는가.

## 2. 관련 연구
LLFuzz 분석·한계, 관련 선행연구 지도.

## 3. 대상 시스템 및 방법론
- OCUDU 아키텍처, 소프트웨어 전용 구성
- State 모델 — M5부터 적용, M1~M4 파서 하니스는 무상태
- Config 스키마 — schemas/config_schema.json 요약
- 파이프라인 — "libFuzzer coverage-guided 엔진 위 field-aware mutation"으로 정확히 표현

## 4. 실험 설계
eval/baseline-design.md, eval/metrics-definitions.md 그대로 반영.

## 5. 결과 [M6 산출물 대기 — 지금은 빈칸]
- 5.1 파이프라인 성능(valid ratio, exec/s)
- 5.2 Coverage(field-aware vs random)
- 5.3 Crash 결과(unique crash, root cause 분류)
- 5.4 재현율
- 5.5 Baseline delta

## 6. 논의
원인 불명 UE 종료 배제 원칙 재확인, 방법론적 한계(state/config 커버리지, PDCP 범위 등).

## 7. 결론 및 향후 과제

## 부록
crash 상세 로그, config_schema.json 전체, 역할·일정.

---
**주의**: 5장 채우기 전까지 틀일 뿐. M6 실행 완료가 유일한 선행조건.
