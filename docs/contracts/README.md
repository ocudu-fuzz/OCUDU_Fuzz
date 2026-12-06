# contracts — 역할 사이 약속

한 역할의 출력이 다른 역할의 입력이 되는 지점. 이것만 초반에 못 박으면 나머지는 병렬로 굴러간다.
바꾸려면 양쪽 동의 + decision-log 기록.

| 계약 | 사이 | 내용 | 기한 | 상태 |
|---|---|---|---|---|
| `mutation-api.md` | MAC · RLC · 평가 | 필드 변형 API 하나로 통일, 중복 구현 금지 | M2 (10/12) | ⬜ 미합의 (P5) |
| [`harness-runner.md`](harness-runner.md) | 인프라 ↔ MAC·RLC | 입력 주입 방식 + 로그 포맷·종료코드 | M1 말 (지연) | 🟡 v1 초안 리뷰 중 (P4) |
| `state-config-injection.md` | 평가 → MAC·RLC | 하니스에 상태·설정을 얹는 방식 | M2 | ⬜ |

원칙: 표준 읽기는 한 명에게 몰지 않는다. 각 슬라이스가 자기 계층(MAC/RLC) 규격을 직접 읽고, 평가 담당이 state/config 전체를 리드한다.
