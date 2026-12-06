# UM RX t-Reassembly 규격 정합성 수정

- 인프라 #65에서 관찰한 UM RX 타이머 조건을 RLC 담당에서 실제 엔티티로 재현하고 수정함.
- 대상은 OCUDU `ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d`의 `lib/rlc/rlc_rx_um_entity.cpp`임.
- 패치·단위 테스트·실행 스크립트를 RLC 폴더에 보관함.
- 실행 스크립트는 고정 OCUDU의 별도 복사본에만 패치를 적용함.
- 공식 submodule, 공식 실험 빌드, 인프라 #65 브랜치는 변경하지 않음.
- 프로토콜 타이머 동작의 회귀 검사임. sanitizer 크래시나 보안 취약점으로 분류한 결과는 아님.

## 원인과 수정

| 원본 행 | 문제 | 수정 |
|---|---|---|
| 231 | 정지 조건에서 `RX_Next_Highest`의 gap을 조회함 | `RX_Next_Reassembly`의 gap을 조회함 |
| 257 | 시작 조건에서 `RX_Next_Highest`의 gap을 조회함 | `RX_Next_Reassembly`의 gap을 조회함 |
| 496 | 만료 후 재시작 조건에서 `RX_Next_Highest`의 gap을 조회함 | `RX_Next_Reassembly`의 gap을 조회함 |
| 224 | 타이머 기준 번호와 재조립 번호를 일반 정수 순서로 비교함 | 기존 `rx_mod_base()`를 사용해 수신 윈도우 기준 순서로 비교함 |
| 230 | 최댓값 다음 번호를 일반 정수 `+1`로 비교함 | 기존 `rx_mod_base()`를 사용해 63→0, 4095→0을 처리함 |

- `RX_Next_Reassembly`는 아직 재조립을 기다리는 가장 이른 번호임.
- `RX_Next_Highest`는 수신된 최고 번호의 다음 번호임.
- 원본은 불완전한 SDU 대신 다음 번호를 조회해서 타이머를 시작하지 않거나, 멈추지 않거나, 만료 후 다시 시작하지 못함.
- SN 조회 3곳만 수정하면 번호 순환 경계에서 기존 타이머를 정지·재시작하여 만료 시각을 뒤로 미루는 문제가 남음.
- 타이머가 계속 실행 중인지뿐 아니라 원래 만료 시점을 지키는지도 검사함.

규격 근거:

- [TS 38.322 V16.2.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138322/16.02.00_60/ts_138322v160200p.pdf), [V17.3.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138322/17.03.00_60/ts_138322v170300p.pdf)
- §5.2.2.2.3·4: gap 검사 대상 SDU는 `RX_Next_Reassembly`임.
- §7.1: UM 번호 연산은 64 또는 4096을 법으로 하고, 순서 비교는 수신 윈도우 기준으로 함.

## 재현 사례

| 사례 | 기대 동작 | 원본에서 확인할 실패 |
|---|---|---|
| SN0의 앞 조각이 빠진 middle segment | 타이머 시작 | 시작하지 않음 |
| 앞 조각이 없는 마지막 segment가 만료된 뒤 첫 segment 도착 | 만료된 SDU 폐기 유지 | 늦은 조각으로 SDU가 전달됨 |
| SN1의 첫 segment 수신 후 SN0 완성 | 남은 SN1에 내부 gap이 없으므로 타이머 정지 | 계속 실행되어 SN1이 폐기됨 |
| 첫 타이머 만료 후 다음 SDU에 내부 gap 존재 | 다음 SDU를 위한 타이머 재시작 | 재시작하지 않음 |
| 최댓값 SN에서 내부 gap이 남은 채 조각 추가 | 원래 만료 기한 유지 | SN 조회만 수정하면 타이머가 재시작됨 |
| 최댓값 SN의 내부 gap을 채웠으나 마지막 조각은 미수신 | 타이머 정지 | 인접 번호 비교까지 수정해야 정상 정지함 |

- 회귀 테스트는 11개 시나리오 × SN6/SN12 = 22개임.
- 실제 `handle_pdu()`, 타이머 manager의 실행 수, 상위 계층으로 전달된 SDU 바이트를 검사함.
- private 상태 주입이나 parser mock을 사용하지 않음.
- SN 경계에는 실제 정상 분할 SDU를 차례로 전달해서 도달함.
- 정상 재조립, gap 없는 첫·중간 조각, gap 없는 만료 후 상태를 대조 사례로 포함함.

## 로컬 검증

- Ubuntu 24.04 / Linux aarch64 / Clang 18.1.3 / ASan·UBSan(no-recover)·LeakSanitizer 사용함.
- 원본 회귀 테스트: 22개 중 6개 통과, 16개 실패함.
- 최종 수정본 회귀 테스트: 22/22 통과함.
- 기존 OCUDU `rlc_um_test`: 44/44 통과함.
- 기존 OCUDU `rlc_um_pdu_test`: 14/14 통과함.
- `ASSERT_LEVEL=NORMAL`과 공식 퍼저와 같은 `NONE`에서 각각 위 결과를 확인함.
- 위 실패는 예상 타이머·SDU 결과와 다른 것을 확인한 GTest assertion 실패임.
- 수정본 실행에서 sanitizer 보고는 없었음.

번호 순환 비교 수정의 필요성도 `ASSERT_LEVEL=NONE`에서 단계별로 확인함.

| 적용한 수정 | 통과 | 실패 | 남은 문제 |
|---|---:|---:|---|
| 원본 | 6 | 16 | 시작·정지·재시작 및 번호 순환 |
| SN 조회 3곳 | 18 | 4 | 순환 경계의 만료 기한·재시작 |
| 위 수정 + 타이머 기준 번호 순서 비교 | 20 | 2 | 순환 경계에서 gap을 채운 뒤 정지 |
| 최종 5조건 수정 | 22 | 0 | 이번 회귀 사례에서 없음 |

- 검사일은 2026-11-05임.
- 적용 패치 SHA-256은 `a7d10932b5aaa392cee4b8fe3a727126fd8d4f21f96be0c739f33fa3ed4c29df`임.
- 빌드 과정에는 기존 `-Wl,--disable-new-dtags`의 compile 단계 unused-argument 경고가 있었음.
- 원본과 수정본은 같은 빌드 옵션·테스트·실행 환경으로 검사함.

## 실행

Ubuntu 24.04, Python 3.12 이상, Clang/LLVM 18, CMake, Ninja, GTest 및 기존 OCUDU 빌드 의존성이 필요함.

```sh
python3 harness/rlc/um_rx_timer_fix/check.py \
  --ocudu-source /path/to/clean/ocudu \
  --work-dir /tmp/um-rx-timer-review-new \
  --jobs 4 --assert-level NONE
```

- `--ocudu-source`는 고정 커밋의 깨끗한 checkout이어야 함.
- `--work-dir`는 새 경로여야 하고 원본 OCUDU 밖에 있어야 함.
- 원본 → SN 조회 3곳 수정 → 타이머 번호 순서 수정 추가 → 최종 5조건 수정 순서로 검사함.
- 수정 전후 회귀 testcase 목록과 전체 실행을 확인함. 사용자 `GTEST_*` 필터·분할 설정은 상속하지 않음.
- `summary.json`, 단계별 로그·GTest XML, 수정된 `ocudu/` 복사본을 남김.
- 원본 소스가 변경되지 않았는지 마지막에 다시 확인함.
- `ASSERT_LEVEL=NORMAL`은 개발 시 assert를 켜는 검사이고, `NONE`은 공식 퍼저 빌드와 같은 assert 설정임.

## 적용 범위

- 이 패치는 로컬 복사본에서 검증한 수정안임. 기본 `scripts/build.sh`는 계속 원본 pin을 사용함.
- 팀의 공식 실험에 반영하려면 upstream 수정본 채택 또는 별도 수정 빌드의 기준·기록 방식 결정이 필요함.
- 새 상태 퍼징 캠페인, 전체 RLC 규격 적합성, 네트워크 동작이나 보안 영향까지 검증한 것은 아님.
