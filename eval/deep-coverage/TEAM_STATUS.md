# 11/20 팀 진행 상황과 이번 측정에 사용한 버전

11/20 기준 main은 `f74d43b`이다. 아래 다섯 PR은 모두 열려 있었다. 각 PR에서 하니스 파일을 가져와 독립 Linux 체크아웃에서 함께 빌드했다. 자세한 파일 목록과 해시는 [측정 소스 명세](source.snapshot.json)에 있다.

| 팀원 작업 | 상태 | 이번 벤치마크에서 확인할 부분 |
|---|---|---|
| 인프라 담당 · [#65](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/65) · `ff50b77` | Draft | UM SN12 단일 PDU의 실제 수신과 50 ms 시간 진행 |
| MAC 담당 · [#71](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/71) · `8bd313f` | Ready | 여러 UM SN12 PDU와 시간 이벤트를 한 엔티티에 전달했을 때의 재조립 |
| 인프라 담당 · [#72](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/72) · `e9da956` | Draft | AM SN12·SN18 수신 엔티티. SN 폭에 따라 타이머 설정도 달라짐 |
| 인프라 담당 · [#73](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/73) · `62588b0` | Draft | MAC UL 수신 처리의 UE·Msg3·MsgA 세 가지 설정 |
| 인프라 담당 · [#76](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/76) · `70d871d` | Draft | 실제 AM RX·TX 연결. 입력 전에 고정 SDU 8개로 송신 창을 준비하므로 빈 입력 대조군과 비교 |

MAC 담당은 #71에 수제 시드·120초 탐색 결과를, 인프라 담당은 #72·#73·#76에 600초 반복 결과를 기록했다. 환경과 입력이 달라 이번 표에는 RLC 담당이 직접 재생한 수치를 사용했다. 다중 PDU 하니스는 시퀀스마다 수용 여부를 한 번 집계한다. 개별 PDU의 수용률이나 SDU의 재조립 성공률은 별도로 관찰해야 한다. [#71 리뷰 기록](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/71#issuecomment-6939967117)

평가 담당의 ④ 실험은 3개 변형 전략의 설정과 분석기를 준비한 상태다. 팀 문서에 따르면 파일럿은 9회 수행됐고, 평가 담당이 결과 폴더를 받아 분석하는 일이 남아 있었다. 러너의 환경 기록·실행 수 계산과 시퀀스 계약은 각각 별도 PR에서 검토 중이다. [평가 평가 #68](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/68) · [환경 기록 #70](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/70) · [계약 #74](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/74) · [집계 #75](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/75)

RLC 담당의 11/16 기준선 #69는 Ready 상태로 리뷰를 기다리고 있다. FA 최적화 #67은 Draft다. #66의 타이머 검증 자료는 11/11 main에 병합됐고 이번 측정의 OCUDU 원본은 기존 pin을 사용했다. [기준선 #69](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/69) · [FA 최적화 #67](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/67) · [타이머 검증 #66](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/66)
