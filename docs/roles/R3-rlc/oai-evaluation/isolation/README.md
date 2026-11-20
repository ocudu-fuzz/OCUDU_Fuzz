# 두 UE의 RLC 수신 격리 시험

**한 UE에서 조각이 빠지거나 중복되거나, 빈 payload를 담은 PDU가 폐기된 여섯 조건에서, 다른 UE의 전달 내용·순서·목적지·가상 전달 시각이 모두 단독 수신 때와 일치했다.** OAI 고정 버전 `cb98db5`에서 두 UE가 같은 RLC UE 관리자와 같은 논리 채널 번호(LCID 4), 데이터 베어러 번호(DRB 1), 12비트 일련번호(SN 0)를 사용했다. 이 구성이므로 공유 조회 경로에서 UE ID가 두 수신자를 구별한다.

| A에 준 입력 | A가 재조립해 전달한 메시지 | B에 전달된 메시지와 시각 |
|---|---|---|
| B 단독 대조 / A 등록 후 무전송 | 없음 | `b` (1 ms), `B1B2` (6 ms), `z` (61 ms) |
| 정상 첫·끝 조각 | `A1A2` (5 ms) | 단독 대조와 일치 |
| 정상 첫·끝 조각 사이의 중간 조각 유실 | 미완성 메시지 전달 0회 | 단독 대조와 일치 |
| 첫 조각 중복 수신 후 정상 끝 조각 | `A1A2` 한 번 (5 ms) | 단독 대조와 일치 |
| payload가 없는 완전 PDU | 폐기 카운터 0→1, 해당 메시지 전달 0회 | 단독 대조와 일치 |

송신자/수신자 역할에 부여한 UE ID(101, 102)와 A·B 등록 순서를 바꿔 각 행을 다시 확인했다. 두 ID 배치에 각각 6개 조건(B 단독 포함), 총 **12/12 조건 통과**다. B는 매번 PDU 4개·14바이트를 수신하고 원래 목적지로 SDU 세 개만 전달했다. A의 네 가지 활성 조건에서 60 ms에 새 단일 PDU를 보냈고 `a`가 한 번 전달돼 A가 이후에도 정상 수신을 진행하는지 확인했다. 위 시각은 고정한 가상 시계의 콜백 발생 시각이다.

## 재현 조건과 관찰 경계

- Ubuntu 24.04 Linux/aarch64, clang 18, UM SN12, RX·TX 버퍼 각 65536바이트, t-Reassembly 50 ms. 조건마다 별도 프로세스를 시작한다. 실행 방법은 아래에 있다. [결과 JSON](result.json)
- `run.sh`는 고정 커밋의 원래 `nr_mac_rlc_data_ind` 함수 본문과 `get_rlc_entity_from_lcid` 본문, 대응 입력 구조체를 선택 컴파일한다. 전체 gNB용 ASN.1·PDCP·F1 의존성 없이 실제 ID 조회→LCID/DRB 조회→UM 수신을 실행하기 위한 구성이다. 원래 UE manager, lock, bearer 등록, UM 수신·재조립과 통계 코드를 링크한다. [upstream 수신 경로](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/nr_rlc_oai_api.c#L147) · [UE 관리자](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/nr_rlc_ue_manager.c)
- 하니스가 bearer 설정과 가상 시계, SDU 수집 콜백을 제공한다. upstream standalone 로그·통계 보조 코드를 쓰고 MAC trace 출력을 생략한다. 콜백에서 엔티티 포인터와 목적지 컨텍스트를 확인하고, 별도 검사에서 각 UE의 실제 목적지·시각·바이트 순서를 기대값과 대조한다. A·B는 단일 스레드에서 교차 수신한다. 결론은 고정된 유실·중복·payload 누락 입력에 대한 RLC 레이어 관찰이며, 무선/MAC 스케줄링·PDCP·동시성·모든 비정상 입력의 격리는 추가 검증 범위다.

```sh
# Linux에서 이 저장소의 루트, OAI는 위 커밋의 깨끗한 체크아웃
OUT="$(mktemp -d)/two-ue"
bash docs/roles/R3-rlc/oai-evaluation/isolation/run.sh "$OAI" "$OUT"
```

`$OUT/result.json`에 UE별 전달 추적, B 수신 통계, 환경과 도구·실행 파일 해시가 남는다. 실행 종료 코드가 0이고 12개 조건에서 대조값이 일치해야 통과한다.
