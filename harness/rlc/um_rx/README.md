# RLC UM RX 엔티티 하니스 (going-deeper b, 인프라) — 비공식

원작: 인프라 PR #65. 기본 빌드에서 extra layer로 옮김(D39, 같은 계열 #72·#73·#76과 빌드 방식 통일). 코드·측정 내용은 #65와 같다.

## 빌드

```bash
OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/um_rx ./scripts/build.sh
```

기본 빌드·`targets.json`(공식 실험)·`r3_rlc_fuzzers`에는 들어가지 않는다.

## 내용

`rlc_um_rx_sn12_fuzzer` (`rlc_um_rx_fuzzer.cpp`)는 파서 대신 실제 수신 진입 함수 `rlc_rx_um_entity::handle_pdu`를 부른다. 입력은 `rlc_um_data_sn12_fuzzer`와 같이 UM data PDU 1개다(H2). `targets.json`·공식 실험에는 들어가지 않는 비공식 타깃이다.

- 설정: sn12, `t_reassembly` 50 ms(gNB 기본 5QI=1 DRB UM 값), metrics 주기 0, DRB1, 윈도우 풀 2048×256.
- 링크: 엔티티가 필요해 `ocudu_rlc`를 링크한다. `r3_rlc_status_parser`와 같은 파서 심볼을 가지므로 STATUS 타깃과 섞지 않고 별도 실행 파일로 둔다.
- H10: `handle_pdu`가 `void`라서, 엔티티에 넣기 전에 같은 헤더 파서 결과로 `count_input(accepted)`를 한 번 호출한다. 뜻은 `rlc_um_data_sn12_fuzzer`와 같다.
- 입력 1개의 순서: 엔티티 생성 → `handle_pdu` → `tick()`+작업 실행을 50회(t-Reassembly 만료까지) → `stop()`·소멸 → `tick()`+작업 실행 1회.
- H4: 프로토콜 상태를 가진 엔티티, 가짜 상위 계층, metrics collector는 입력마다 새로 만든다. 아래 객체는 프로세스에서 공유한다. 공유 객체는 프로토콜 상태를 갖지 않는다. 다만 `timer_manager` 내부 자료구조는 실행 이력에 따라 달라진다(아래 측정).

| 공유 객체 | 입력이 남길 수 있는 것 | 입력 끝의 정리 |
|---|---|---|
| 윈도우 세그먼트 풀 | 세그먼트 칸 | 엔티티 소멸 시 윈도우가 모든 칸을 반환 |
| `timer_manager` | 타이머 슬롯, 내부 큐·deque 블록 | 소멸 뒤 `tick()` 1회로 삭제 명령 처리. 내부 블록·빈 슬롯 목록 상태는 남는다(아래 측정) |
| `manual_task_worker` | 대기 작업 | `run_pending_tasks()` |
| `null_rlc_pcap` | 없음 | — |

- 공유 객체 영향 측정(sn12 시드 `corpus/rlc/rlc_um_data_sn12_fuzzer`, ASLR 끔):
  - 방법: merge 모드 control file의 PC·feature 집합 비교. 0바이트 `empty`는 merge가 건너뛰어 시드 8개다. 8개를 한 프로세스에서 1번씩, 2500번씩(윈도우 풀 2048칸보다 많음) 이어 실행해도 `lib/rlc` 소스로 기호화되는 PC·feature는 시드별 단독 실행의 합집합과 같았다(추가·빠짐 0).
  - 차이는 `lib/rlc` 밖에서만 나왔다: 1회 초기화 분기(이 하니스의 static, `count_input`, byte_buffer fallback 풀), byte_buffer 풀 블록 재사용, 로거 조회, `timer_manager` 내부 큐·deque의 블록 할당·재사용 분기(기호화 안 된 PC 1개 제외). 로거 저장소·byte_buffer 풀은 OCUDU 전역 객체이며 파서 하니스도 같다.
  - 한계: 집합 비교라서 앞 입력이 남긴 일이 이미 덮인 경로를 다시 실행하는 경우(예: 지난 입력 타이머의 만료 처리)는 잡지 못한다. 실행 순서도 libFuzzer가 정한 한 가지만 봤다. 이 한계는 아래 실행 횟수 비교로 보완했다.
  - 실행 횟수 비교(coverage 빌드, `lib/rlc` 코드 구역 760개, 순서를 명령줄로 지정): 시드 9개의 순서쌍 81개 모두에서 한 프로세스 횟수 = 따로 돈 횟수의 합이었다(프로세스당 1회인 윈도우 풀 생성 1곳만 예외). 시드당 1000/2000/3000회 연속 반복에서 횟수가 정확히 비례했다. 지난 입력 타이머의 만료 처리가 다음 입력에서 다시 실행되는 일은 없었다.
  - 부작용: 실행 이력 때문에 생긴 coverage로 입력이 corpus에 더 저장될 수 있다(입력이 새 경로를 연 것이 아님). 시드 9개를 2500개씩 복사해 corpus 모드로 읽으면 INITED의 `corp:`가 8(1벌) → 18(2500벌, `-detect_leaks=0`이면 17)이었다. 실제 퍼징 중 저장 수는 재지 않았다.
  - 위 2500벌 corpus 읽기에서 libFuzzer는 누수 확인용 재실행을 425회 더 했다(`-detect_leaks=0`이면 실행 수 20426 → 20001). 공유 객체가 입력 도중 할당한 메모리를 다음 입력까지 들고 있기 때문으로 본다. LeakSanitizer 보고는 없었다.
  - RSS: 시드 9개를 단일 파일 모드로 반복, ASan quarantine 끔. 9만·90만·270만 회 실행의 최대 RSS 102·103·103 MB. quarantine 기본값에서는 213·428·428 MB다(ASan이 해제 메모리를 붙잡아 두는 몫).
- 시험 퍼징(M4와 같은 libFuzzer 설정 timeout 5·rss_limit_mb 2048·max_len 4096·len_control 100, 600초 × 3회, seed 1000/1001000/2001000, 파서 하니스와 함께 6개 동시 실행): crash 0. `rlc_rx_um_entity.cpp` 줄 coverage 192/314(llvm-cov export 요약 기준)이고 3회 모두 같은 줄 집합이다. libFuzzer cov는 6.5만 회(약 2초) 안에 622가 된 뒤 끝까지 늘지 않았다. 남은 줄은 대부분 PDU 여러 개로 쌓인 상태가 있어야 닿는 것으로 본다(소스 읽기 분류, 실행 확인 안 함).
- 가짜 상위 계층은 SDU 바이트를 한 번 읽고 버린다(저장하지 않음).
- 새 엔티티에서 시작하므로 sn12 SN 2048~4095는 첫 PDU에서 폐기된다. 이것은 실제 동작이다. 여러 PDU로 상태를 쌓는 것은 이 하니스의 범위가 아니다.
