# 11/23 피드백 자료 · OAI RLC UM 하니스 부착과 전달 검증

OAI는 OCUDU와 별개인 오픈소스 5G 기지국 구현이다. 지난주에는 OAI에서 데이터 조각(PDU)을 받을 함수를 찾고 OAI가 제공하는 테스트를 실행했다. 이번에는 그 함수에 직접 연결하는 작은 테스트 프로그램(하니스)을 만들어, 두 조각을 받으면 원래 메시지(SDU)를 상위 계층에 전달하는지 확인했다. [지난주 부착점 검토](https://github.com/ocudu-fuzz/OCUDU_Fuzz/blob/9e66b20b0a5794496b60d3853f6dd56c010ecb64/docs/roles/R3-rlc/coverage-map/OAI-entrypoint-review.md)

하니스는 UM SN12 수신 엔티티를 만들고 실제 `recv_pdu`를 호출한다. OAI가 메시지를 상위 계층에 건넬 때 실행되는 함수에서 전달 횟수와 메시지 내용을 확인한다. 정상 입력 세 조건을 각각 새 Linux 프로세스에서 실행했다.

| 입력 | 상위 계층에 전달된 메시지 | UM 구현의 줄 | 분기 | 함수 |
|---|---|---:|---:|---:|
| 생성·시간 진행·해제만 | 0회 | 36/485 | 2/208 | 4/23 |
| 완전한 메시지 한 개 | `ABCD` 1회 | 62/485 | 6/208 | 5/23 |
| 같은 메시지를 두 조각으로 분할 | `AB`를 받은 직후 0회. 이어서 `CD`를 받은 뒤 `ABCD` 1회 | 194/485 | 69/208 | 12/23 |

분할 조건에서 OAI는 첫 조각을 보관했다가 두 번째 조각이 왔을 때 완성한 데이터를 전달했다. 194/485줄은 이 조건에서 `nr_rlc_entity_um.c`에 계측된 485줄 중 194줄이 실행됐다는 의미다. 표는 결과 JSON의 조건별 `file_summary`에서 가져왔다. `executed_functions`에는 드라이버 등 함께 연결한 소스의 함수도 포함된다. [하니스 소스](oai-paired.c) · [입력·버전·실측 결과](result.json)

각 조건은 UM SN12 엔티티 하나에 미리 정한 입력을 넣어 실행했다. 프로젝트 ⑥에서 남은 검증 항목은 OAI에서 FA와 baseline으로 입력을 변형했을 때의 효과 비교, 그리고 한 UE의 입력이 다른 UE의 데이터 처리에 영향을 주는지 보는 격리 검사다.

## Linux에서 재실행

Ubuntu 24.04.5/aarch64, Clang·LLVM 18.1.3에서 실행했다. SN 폭은 12비트, t-Reassembly는 50 ms다. 재조립과 타이머는 OAI 코어가 처리하고, 로그와 시간 통계에는 upstream의 standalone 테스트 구성을 사용한다. OAI 소스는 [고정 커밋](https://github.com/OPENAIRINTERFACE/openairinterface5g/commit/cb98db5b5d2d95c86673821bfc9fa1be9e225b97)을 사용한다.

프로젝트 루트에서 `OAI`를 고정 커밋의 OAI 체크아웃 절대 경로로 설정하고 아래를 실행한다. LLVM 18의 clang, llvm-cov, llvm-profdata가 필요하다.

```sh
OAI=$(cd "${OAI:?Set OAI to the OAI checkout}" && pwd)
TEST_DIR="$(pwd)/docs/roles/R3-rlc/oai-um"
OUT="$(mktemp -d)/results"
test "$(git -C "$OAI" rev-parse HEAD)" = cb98db5b5d2d95c86673821bfc9fa1be9e225b97 &&
  bash "$TEST_DIR/oai-paired.sh" "$OAI" "$TEST_DIR/oai-paired.c" "$OUT"
```

세 조건이 모두 `result=pass`여야 한다. 로그·프로파일과 조건별 LLVM JSON은 `$OUT`에 저장된다.

**교수님께 여쭐 점** — 정상 입력의 수신·재조립과 실제 전달을 확인했습니다. 남은 기간에는 두 구현에서 같은 입력의 처리 결과를 더 비교하는 것과 다중 UE 격리 시험 중 어느 쪽을 우선하면 좋을까요?
