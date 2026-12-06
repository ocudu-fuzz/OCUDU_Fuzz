# OAI NR RLC UM 부착점 확인 — 2026-11-15

RLC 담당의 11/16 산출물이다. **UM 엔티티 API를 부착 후보로 확인했고, upstream의 기존 독립 테스트 2개를 직접 빌드·실행했다.** 우리 libFuzzer/FA 하니스 이식, OAI coverage 비교, 2-UE 격리 검사는 아직 수행하지 않았다. 실제 부착·구현은 핵심 트랙 완료 및 교수님 피드백 후 ⑥의 범위다.

## 조사 기준과 진입점

- 공식 저장소: `OPENAIRINTERFACE/openairinterface5g`의 `develop`을 2026-11-15 조회.
- 고정 커밋: [`cb98db5b5d2d95c86673821bfc9fa1be9e225b97`](https://github.com/OPENAIRINTERFACE/openairinterface5g/commit/cb98db5b5d2d95c86673821bfc9fa1be9e225b97).
- 후보 모드: NR RLC UM, SN 6/12비트. 먼저 한 조합으로 연결을 검증한 뒤 확장할 수 있다. 모드·SN 폭은 PDU 앞에 붙이는 선택 바이트가 아니라 엔티티 생성 인수다.

| 필요한 기능 | 확인한 API/근거 | 향후 연결 시 조건 |
|---|---|---|
| 엔티티 생성 | [`new_nr_rlc_entity_um()`](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/nr_rlc_entity.c#L133) | `rx_maxsize`, `tx_maxsize`, 전달 callback/context, `t_reassembly`, `sn_field_length`를 고정. SN은 6 또는 12만 허용 |
| raw PDU 수신 | [`nr_rlc_entity_t::recv_pdu(entity, char *buffer, int size)`](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/nr_rlc_entity.h) → [`nr_rlc_entity_um_recv_pdu()`](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/nr_rlc_entity_um.c#L265) | raw NR RLC PDU와 길이. `size_t`→`int` 범위를 확인하고 입력 크기 상한을 명시. OCUDU `byte_buffer`와 다른 어댑터 필요 |
| SDU 관찰 | 생성자에 `deliver_sdu(void *, entity *, char *, int)` 전달 | 완전 PDU는 입력 버퍼 내부, 재조립 경로는 임시 SDU 버퍼를 callback에 전달하므로 callback 안에서 관찰/복사. 포인터를 수명 밖으로 보관하지 않음 |
| 타이머 진행 | [`set_time(entity, uint64_t now)`](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/nr_rlc_entity_um.c#L661) | 함수가 `t_current`를 갱신하고 `check_t_reassembly()` 호출. wall clock 대신 명시적 가상 시간/이벤트 순서 정의. upstream 테스트는 시간 1부터 증가 |
| 상태 초기화 | [`reestablishment()` / `clear_entity()`](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/nr_rlc_entity_um.c#L749) | 재설정이 새 엔티티 생성과 통계까지 동일하다고 가정하지 않음. 최초 연결은 입력/시퀀스마다 생성·삭제로 상태 분리 검증 |
| 해제 | [`delete_entity()` → `nr_rlc_entity_um_delete()`](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/nr_rlc_entity_um.c#L755) | RX/TX 목록 정리, time-average 객체 및 entity 해제 |

수신 반환형은 `void`다. OCUDU 파서의 bool을 그대로 쓰는 H10 `valid_ratio`를 이 API에 동일하게 붙일 수 없다. 폐기 통계/SDU callback/코드 관측 지점 중 무엇을 뜻하는지 별도 계약이 필요하다. 타이머 경계의 정의도 각 구현에서 확인해야 하므로 단순히 같은 시간 숫자를 넣었다는 이유로 동등한 실험이라고 주장하지 않는다.

## 의존성 및 실제 확인

[`nr_rlc/CMakeLists.txt`](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/CMakeLists.txt)는 `nr_rlc_core`에 entity AM/UM/TM, PDU/SDU, RX manager를 묶는다. `nr_rlc_oai_api.c`·UE manager·ASN.1을 포함하는 상위 `nr_rlc`와 구분되어 있어, 전체 gNB 없이 코어를 호출하는 경로가 있다.

[`tests/Makefile`](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/tests/Makefile)는 `_STANDALONE_TESTING_`과 코어 C 파일들을 사용한다. [`tests/LOG/log.h`](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/tests/LOG/log.h)는 출력용 로깅, [`tests/time_stat.c`](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/tests/time_stat.c)는 time-average 통계 stub이다. 프로토콜의 `set_time()`/t-Reassembly 로직은 실제 UM 구현이다. 이 테스트 구성을 production 로깅·통계·gNB 통합 검증으로 확대하지 않는다.

2026-11-15 Ubuntu 24.04/aarch64 컨테이너에서 upstream 파일을 고치지 않고 실행했다.

```sh
# 위 커밋의 소스에서
cd openair2/LAYER2/nr_rlc/tests
make TEST=test3 all
make TEST=test13 all
```

| upstream 사례 | 코드에 설정된 SN 폭 | 검증 | 결과 |
|---|---:|---|---|
| [`test3.h`](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/tests/test3.h) | 6 | 기본 UM SDU→PDU→수신, 전달 결과를 저장된 예상 출력과 diff | 종료 0, 출력 일치 |
| [`test13.h`](https://github.com/OPENAIRINTERFACE/openairinterface5g/blob/cb98db5b5d2d95c86673821bfc9fa1be9e225b97/openair2/LAYER2/nr_rlc/tests/test13.h) | 12 | 분할된 SDU의 중간 PDU 유실; `TEST` 출력과 예상 출력 diff, 별도 실행 로그에서 타이머 만료 관찰 | 종료 0, `TEST` 출력 일치, 만료 로그 확인 |

`tests/test.c`가 생성자→`recv_pdu`→`set_time`→`delete_entity`를 실제로 호출한다. 빌드·make 로그는 로컬 `out/coverage-map-20261115/oai-smoke.log`, 실행 원문은 그 아래 `oai-source/openair2/LAYER2/nr_rlc/tests/test{3,13}.run_pre`에 보존했다. Makefile은 `TEST`로 시작하는 행만 예상 출력과 비교한다. `test13.run_pre`에서 타이머 만료 로그도 확인했지만, 이것이 타이머 내부 상태나 정확한 만료 경계의 자동 단언을 뜻하지는 않는다. 컴파일러는 이 Makefile의 기본 **GCC 13**이며 `--coverage`는 GCC 계측이다. OCUDU LLVM coverage 수치에 합산하지 않는다. 두 고정 사례의 통과는 fuzzing 성공·전체 OAI 적합성·취약점 유무의 증명이 아니다.

주의: 같은 pin의 `test4.h` 주석은 SN12라고 하지만 실제 생성 인수는 6이다. 따라서 이번 SN12 근거는 실제 인수가 12인 `test13.h`로 선택했다.

## ⑥으로 넘길 구현 조건

1. 한 UM/SN 조합의 생성·PDU 수신·SDU callback·해제를 연결하고 입력 간 상태 오염이 없는지 검사한다.
2. standalone 로깅/통계 대체 범위를 명시하고 libFuzzer, ASan/UBSan, LLVM coverage 빌드를 별도로 검증한다. 실제 F1/ASN.1/UE manager 통합은 별도 범위다.
3. 기존 RLC FA의 raw PDU layout과 설정이 맞는지 확인한다. OCUDU 객체를 전제한 하니스·빌드·측정 경로는 재사용만으로 해결되지 않는다.
4. baseline/FA의 설정·시드·시간·리셋·관찰 기준을 맞춘다. OCUDU와 OAI의 coverage 분모는 서로 다르므로 % 크기를 직접 우열로 비교하지 않는다.
5. 다중 UE 격리는 공유 UE 선택/전달 경로를 포함하는 별도 검사가 필요하다. 독립 UM 엔티티 2개의 테스트만으로 2-UE 격리를 검증했다고 하지 않는다.
