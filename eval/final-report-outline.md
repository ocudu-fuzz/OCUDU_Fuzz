# 최종 보고서 (초안 — 5장은 M6 결과가 나올 때까지 비움)

> 상태: 1~4장 초안, 5장 빈칸, 6~7장 골격. `【 】`는 팀 확정 또는 확인 필요 항목.
> 용어: 축 1의 비교 조건은 "default 바이트 변형(libFuzzer 기본 mutation)"으로 쓴다. 두 조건 모두 같은 coverage-guided 엔진 위에서 돌아가므로 "random"이라고 쓰지 않는다.

## 1. 서론

### 1.1 배경
셀룰러 베이스밴드의 하위 계층(PDCP, RLC, MAC, PHY)에서 발생하는 메모리 오염은 무선으로 도달해 악용될 수 있으나, NAS·RRC 같은 3계층 프로토콜에 비해 체계적인 연구가 적었다[1]. 이 계층의 파서는 신뢰할 수 없는 입력을 가장 먼저 받는 위치에 있어, 한 번의 입력 처리 오류가 기지국이나 단말의 프로세스 손상으로 이어질 수 있다.

### 1.2 문제
기존의 하위 계층 동적 시험(LLFuzz)은 상용 베이스밴드에 무선(OTA)으로 입력을 주입하므로 시험 속도가 느리고, 베이스밴드의 crash나 리셋으로 드러나는 메모리 오염만 탐지하며 crash의 root cause를 메모리 수준에서 규명하지 못한다고 스스로 밝히고 있다[1, §9]. 또한 LTE를 주 대상으로 하며 5G는 PDCP 구조 2개를 다룬 개념 증명에 그친다[1, §7.4, §9].

### 1.3 연구 질문과 범위
오픈소스 5G RAN인 OCUDU의 MAC·RLC 파서를 하드웨어 없이 in-process로 퍼징할 수 있다면, 3GPP 필드 구조를 아는 변형(field-aware)과 상태·설정 인식은 libFuzzer 기본 바이트 변형 대비 얼마나 효과적인가? 그리고 우리가 찾은 결함 중 OCUDU의 기존 테스트 인프라가 재현하지 못하는 비율은 얼마인가?
범위는 MAC과 RLC로 한정한다. PDCP는 여력이 있을 때 확장하며, PHY와 상위 계층(NAS, RRC)은 다루지 않는다. 위협 모델은 악성 또는 오작동 UE가 상향 링크(UL-SCH)로 보내는 입력이 기지국 하위 계층에 도달하는 경우이다.

## 2. 관련 연구

### 2.1 LLFuzz
LLFuzz는 PDCP, RLC, MAC, PHY를 대상으로 한 무선 동적 시험 프레임워크로, 상용 베이스밴드 15종(5개 제조사)에서 이전에 알려지지 않은 메모리 오염 9건(MAC 5, RLC 2, PDCP 2)을 발견했다[1]. 핵심 설계는 세 가지이다.
- 3GPP 명세로부터 문법적으로 유효한 시험 입력 생성(§4.3.1)
- 논리 채널 수립 단계에 따른 4개의 채널 중심 상태 정의(§4.3.2, §5.2)
- RRC Connection Reconfiguration으로 단말의 계층별 설정을 바꿔 상용망에서 드문 패킷 구조 유도(§4.3.3)
MAC 변형은 LCID 변형과 길이 필드의 경계값(0, 2^7−1 등), RLC 변형은 PDU 구조별 절단과 SN·LI 경계값을 쓴다(부록 D)[1].

### 2.2 우리가 계승하는 것
| LLFuzz의 요소 | 이 프로젝트에서의 대응 |
|---|---|
| 명세 기반 시험 입력 | TS 38.321/322에서 추출한 필드 스키마(`config_schema.json`)와 field-aware 변형 |
| 채널 중심 상태 4개 | 5G gNB 수신 관점으로 재매핑한 상태 S1~S4 (적용은 M5 엔티티 수준) |
| RRC로 설정 변경 | 하니스가 설정(SN 길이)을 직접 주입, 설정별 바이너리 분리 |
| LCID·길이 경계값 변형 | 같은 방향의 경계값 연산자(길이 0·±1·max, 예약 비트, reserved LCID) |

### 2.3 한계와 이 프로젝트의 차별점
| LLFuzz의 한계[1] | 이 프로젝트 |
|---|---|
| OTA 시험이 느림(§7.3: 안정 조건에서 60초에 최대 220건, 장비당 42.5~58.5시간) | 소프트웨어 전용 in-process 실행. 처리량 【실측 잠정】 MAC 약 8천 건/초, RLC 5만~43만 건/초 (파서 단독 호출 대비이므로 직접 비교는 아님) |
| baseline crash·리셋으로 드러나는 오염만 탐지(§9) | ASan/UBSan으로 조용한 오염도 탐지하고 스택을 확보 |
| crash의 root cause를 메모리 수준에서 규명 불가(§9) | stack_hash 자동 집계와 root cause 수동 묶음을 분리해 보고 |
| LTE 중심, 5G는 PDCP 구조 2개의 PoC(§7.4, §9) | 5G NR MAC·RLC를 대상으로 시작 |

비교 시 주의: LLFuzz는 상용 단말 베이스밴드가, 이 프로젝트는 OCUDU 기지국 소프트웨어가 대상이다. 따라서 이 프로젝트의 결과는 OCUDU 구현에 대한 것이며 상용 베이스밴드로 일반화하지 않는다.
처리량 비교도 OTA로 장비에 입력을 보내는 시험과 파서 함수를 직접 호출하는 실행이라는 서로 다른 조건의 값이므로 규모 감각으로만 쓴다.

### 2.4 대상 소프트웨어: OCUDU
OCUDU는 5G CU/DU(RAN의 베이스밴드 구성요소)의 오픈소스 스택으로, 미 국방부 FutureG Office가 추진해 DeepSig와 SRS가 주도하는 것으로 2025년 9월에 발표되었다[2]. 이후 Linux Foundation 산하 OCUDU Ecosystem Foundation에서 호스팅하며, SRS가 기여한 srsRAN 코드를 기반으로 한다(srsRAN Project는 deprecated로 전환)[3]. 【발표·보고서에서 쓸 때 2차 출처(보도) 기반임을 인지하고, 가능하면 프로젝트 공식 페이지로 교체】
【선행연구 지도 표: 원본 자료의 표를 여기에 재사용】

## 3. 대상 시스템 및 방법론

### 3.1 대상 시스템과 실행 구성
대상은 OCUDU의 하위 계층(MAC, RLC)이다. 무선 장비 없이 순수 소프트웨어로 실행하기 위해 【ru_dummy / testmode / ZMQ 구성: A5 슬라이드 4·5 기준으로 확인】을 사용한다.

### 3.2 퍼징 진입점과 하니스
퍼징은 전체 gNB가 아니라 파서 함수를 직접 호출하는 in-process 방식이다. MAC의 진입점은 `mac_ul_sch_pdu::unpack()`이며, 실제 수신 경로는 FAPI 변환 계층(`fapi_to_mac_indications_fastpath_translator`)에서 `mac_ul_processor`, `pdu_rx_handler`를 거쳐 이 함수에 도달한다. RLC는 UM 데이터, AM 데이터, AM STATUS의 세 파서(`rlc_um_read_data_pdu_header`, `rlc_am_read_data_pdu_header`, `rlc_am_status_pdu::unpack`)를 진입점으로 한다. 이 파서들은 소켓·타이머·RRC 상태에 의존하지 않는 무상태 함수임을 확인했다. MAC의 `mac_ul_sch_pdu`는 내부에 크기 4096의 정적 벡터를 가지므로 하니스에서 정적 객체로 두고 매 실행마다 비운다.

### 3.3 Config 스키마와 주입
RLC의 SN 길이(UM 6/12비트, AM 12/18비트)는 PDU 안에 표시되지 않아, 파서는 외부에서 설정값을 받아야 헤더를 해석할 수 있다. 따라서 이 값은 변형 대상이 아니라 하니스가 주입하는 설정이다. 우리는 설정별로 하니스 바이너리를 분리하는 방식을 택했다(UM6, UM12, AM12, AM18, STATUS12, STATUS18의 6개 RLC 타깃과 설정이 없는 MAC 1개, 총 7개 타깃). 입력 첫 바이트를 설정 선택에 쓰는 대안은 기존 유닛테스트 벡터를 시드로 쓸 수 없고 corpus 재사용성이 떨어져 배제했다. 변형 대상 필드는 3GPP TS 38.321/38.322에서 추출해 기계가 읽는 스키마(`config_schema.json`)로 정리했으며, 필드마다 변형 우선순위(3/2/1)와 경계값을 둔다. MAC은 LCID, 길이 필드, MAC CE(BSR, PHR), 예약 비트를, RLC는 세그먼트 정보(SI)와 오프셋, 폴링 비트 등을 포함한다.

### 3.4 State 모델의 적용 범위
LLFuzz가 논리 채널 수립 단계로 정의한 4개 상태[1, §5.2]를 5G gNB 수신 관점에서 재매핑해 S1~S4를 정의했다.
| 상태 | 트리거 | RNTI | 채널 | `unpack()` 도달 |
|---|---|---|---|---|
| S1 RACH | Msg1/2 | RA-RNTI | PRACH | 아니오 (PHY 단) |
| S2 CCCH | Msg3 | TC-RNTI | CCCH/SRB0 | 예 (최초 진입점) |
| S3 SRB | Msg4~RRC setup complete | C-RNTI | DCCH/SRB1(→SRB2) | 예 |
| S4 DRB | RRC reconfiguration 이후 | C-RNTI | DTCH/DRB | 예 (RLC AM/UM) |
무상태 파서에는 이 모델이 적용되지 않는다. 따라서 M1~M4의 결과는 파서 수준 결함 탐지에 한정되고, 상태 모델은 재조립 버퍼·윈도·타이머를 갖는 엔티티 수준 하니스(M5)에서 적용한다.

### 3.5 파이프라인
시드에서 시작해 mutation, 대상 함수 실행, ASan/UBSan 판정으로 이어진다. 엔진은 libFuzzer의 coverage-guided 방식이며, 이 프로젝트의 기여는 엔진 위에 얹은 field-aware mutation이다. 커버리지 피드백 자체는 비교 조건 모두에 동일하게 적용되므로 "coverage-guided 도입"을 기여로 주장하지 않는다. field-aware 변형은 libFuzzer의 custom mutator 인터페이스로 구현하며, 필드 종류(길이, LCID 열거형, 예약 비트, 플래그, 페이로드, 개수)별 연산자 【v1 연산자 목록: mutation API 확정(P5) 후 최종 반영】를 제공한다.

## 4. 실험 설계

### 4.1 비교 조건 (baseline)
축 1은 같은 coverage-guided 엔진 위에서 (a) libFuzzer 기본 바이트 단위 변형과 (b) field-aware 변형을 비교한다. 두 조건의 차이는 mutation 전략뿐이다. 【field-aware 조건이 기본 변형으로 돌아가는 비율 p: MAC 구현 후 확정, 기록】 축 2(재현축, D28·D31)는 알려진 crash(MAC-LBSR-A/B)를 정답지로, 두 조건이 skip-known OFF 상태에서 각각 얼마나 빨리(시간·누적 실행 수) 닿는지 비교한다(`eval/repro-axis-design.md`). 최종 coverage가 포화로 같아 축 1만으로는 두 조건을 가르지 못했기 때문이다. 우리 crash를 OCUDU 기존 테스트가 재현하는 비율(기존 인프라 재현율)은 별개의 보조 지표이며 【여력 시, OCUDU 기존 fuzz 하니스 조사(인프라·MAC) 확정 후】 다룬다.

### 4.2 공정성 규칙과 실행 파라미터
두 조건은 동일 seed·동일 시간 예산·동일 머신(공식 = 공식 Docker 머신)·동일 병렬도(4)에서 실행하고, exec/s는 같은 실험 안의 조건 간에만 비교한다(D18, D22, D28). 예산은 케이스 수가 아닌 시간으로 정한다. RLC 파서는 초당 5만~43만 건(실측)을 처리해 10만 케이스가 1초 이내에 끝나므로 케이스 수 기준은 의미가 없기 때문이다. 중간 예비 실험은 타깃·조건당 600초 1회였고(7개 타깃 × 2조건, 병렬 4), 본 실험은 600초 5회로 약 3시간이 든다(14개 바이너리 × 600초 × 5회 ÷ 병렬 4). 반복 5회는 5 대 5 비교에서 Mann-Whitney 정확검정의 최소 양측 p값이 약 0.008이어서 유의성 판단이 가능한 최소 규모에 가깝다(3 대 3은 0.1이라 불가). MAC의 알려진 크래시 시그니처는 매 실행을 재시작시켜 처리량을 크게 떨어뜨리므로, 축 1은 두 조건 모두 skip을 켜고(D18⑨, 목록은 실험 전 동결) 축 2(재현축)는 알려진 크래시가 정답지이므로 끄되 그 실험 안의 모든 조건이 같게 한다. 7개 파서는 최종 coverage가 포화해 같았으므로(D30), 축 1의 판정은 최종 값이 아니라 포화에 이르는 실행 수·시각 곡선(`eval/cov_curve.py`)으로 한다. 재현축은 짧은 run이라 반복을 늘리는 안(20회)을 검토 중이다【MAC 동의 후 확정, `eval/repro-axis-design.md`】.

### 4.3 지표
valid ratio는 하니스가 파서 판정 직후 보고하는 값으로, 파서가 오류 없이 파싱한 입력의 비율이다. exec/s는 재시작을 포함한 wall-clock 기준 처리량이다. coverage는 llvm-cov의 line, branch, function, region이며 분모는 하니스별 타깃 파일로 한정한다. unique crash는 stack_hash로 자동 집계하고 root cause 묶음은 수동으로 별도 보고한다. 알려진 시그니처는 제외한다. 첫 crash 시각은 실험 시작부터 첫 unique crash까지의 시간이며, 미발견 run이 섞이므로 평균 대신 발견 비율과 중앙값으로 보고한다. 일부 RLC 파서는 시드만으로 coverage가 포화하므로 이 경우 coverage 대신 첫 crash 시각과 unique crash로 비교한다.

## 5. 결과 [★M6 산출물 — 지금은 빈칸]
| 하위섹션 | 채울 내용 |
|---|---|
| 5.1 파이프라인 성능 | valid ratio, exec/s (M4 예비 수치 + M6 최종 수치 비교) |
| 5.2 Coverage | field-aware vs 기본 변형, 하니스별 타깃 파일 기준 |
| 5.3 Crash 결과 | unique crash(stack_hash), root cause 분류, 첫 crash 시각 |
| 5.4 재현축 결과 | 서명별 발견률, 첫 적중 시각·누적 실행 수 중앙값, log-rank(중단 반영), 시드 조건 A·B 따로. 한계(정답지가 2~3바이트 입력의 MAC crash 둘뿐)를 함께 |
| 5.4b 기존 인프라 재현율 | A~D 등급 분류와 재현율, 미탐지율(1 − 재현율) (여력 시) |
| 5.5 Baseline delta | 타깃별 평균±표준편차, Mann-Whitney 정확검정 |
| 5.6 M5 state-aware 결과 | state 지점 커버리지, 시퀀스 변형 연산자의 효과 (M5 완료 시) |

## 6. 논의
- 이 연구의 결과는 OCUDU 구현에 대한 것이며 상용 베이스밴드로 일반화하지 않는다.
- M1~M4는 파서 수준이라 재조립·윈도·타이머에 의존하는 결함은 M5 엔티티 수준 하니스 전에는 도달하지 못한다.
- 원인 불명 UE 종료는 배제하고 root cause가 규명된 것만 성과로 집계한다.
- 일부 RLC 파서는 시드만으로 coverage가 포화해 coverage 기반 비교가 불가능하며, 이 경우 첫 crash 시각과 unique crash에 의존한다.
- MAC의 known 크래시 skip 정책이 처리량과 탐지 시점에 영향을 준다【정책 확정 후 기술】.
- 방법론적 한계: PDCP 포함 여부, state/config 커버리지의 미비.

## 7. 결론 및 향후 과제
- LLFuzz 대비 계승·확장 지점 요약 【결과 확정 후 작성】
- PDCP/PHY는 이번 범위에 포함하지 않았음을 명시

## 참고문헌
[1] T. D. Hoang, T. Oh, C. Park, I. Yun, Y. Kim, "LLFuzz: An Over-the-Air Dynamic Testing Framework for Cellular Baseband Lower Layers," USENIX Security Symposium 2025, pp. 5267–5286. https://www.usenix.org/conference/usenixsecurity25/presentation/hoang
[2] "DeepSig and SRS Chosen by DOD FutureG Office to Lead OCUDU, The Open Source 5G/6G RAN Initiative," Business Wire, 2025-09-30.
[3] "OCUDU moves into big time with major vendor backing," The Mobile Network. https://the-mobile-network.com/?p=24604

## 부록
- 발견된 crash 상세 로그
- config_schema.json 전체
- 팀 역할·일정 (마일스톤 표 재사용)
