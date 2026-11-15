# ① 커버리지 맵·벤치마크 — R3, 11/16 기준선

중간발표 이후 역할 배정에 따른 **기존 하니스의 도달 범위 측정 및 심화 하니스 담당자 인계**다. R1의 ② 단일 PDU 엔티티 하니스, R2의 ③ 다중 PDU 재조립, R4의 ④ FA 비교 실험과 구분한다. 팀 결정 정본은 `docs/decision-log.md`이며, 이 문서가 새 팀 정책이나 전체 역할표를 확정하는 것은 아니다.

## 범위와 재현 조건

| 항목 | 이번 기준선 |
|---|---|
| 프로젝트 소스 | main `f74d43b5efb6c4321ba9122cace919a0b5c2463d` |
| OCUDU pin | `ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d`, 원본 수정·타이머 패치 적용 없음 |
| 프로파일 | `harness/common/targets.json`의 MAC 1 + RLC 6, baseline/FA 총 14개 |
| RLC 설정 | UM DATA SN6/12, AM DATA SN12/18, AM STATUS SN12/18; 각 바이너리에서 고정 |
| 환경 | Ubuntu 24.04, Linux 6.8.0-47-generic, aarch64, Apple M3/Colima; 컨테이너 CPU quota 4, 메모리 6 GiB |
| 컴파일러/도구 | Ubuntu Clang/LLVM 18.1.3, 프로젝트 `scripts/build.sh` |
| 빌드 | `RelWithDebInfo`, `ASSERT_LEVEL=NONE`, `REQUIRE_FIELD_AWARE=ON`, `OCUDU_FUZZ_SKIP_KNOWN=1` |
| coverage 계측 | `BUILD_MODE=coverage`, sanitizer 없음; 계측 빌드는 corpus 재생 전용 |
| 경로 필터 | 빌드 당시 소스 `/tmp/r3-coverage-source/third_party/ocudu` 아래 `lib/mac/` 또는 `lib/rlc/`만 |
| 시드 기준선 | 커밋된 해당 base 타깃 시드(README·md·숨김 파일 제외)를 같은 프로파일의 두 바이너리에 똑같이 재생 |
| 재생 예산 | 각 corpus 파일을 명시적 입력으로 한 번씩, `-runs=1 -timeout=10`; 변형 탐색 예산과 구분 |
| 추가 탐색 | baseline 7개만 각 60초·1회, 동시 타깃 2, seed=161100, timeout=5, RSS=2048 MiB, max_len=4096, len_control=100; ASan+UBSan 빌드 |
| 기록 | 입력 목록·SHA-256, binary/build_info/profile/export hash, source commit/파일 hash, 명령·종료코드, 환경 |

이번 main의 파서·변형 코어를 그대로 사용한다. PR #65 엔티티 하니스와 Draft #67 최적화 코어를 미리 섞지 않는다. MAC known skip은 양쪽 빌드에 동일하게 켰으며, known-crash 재현축 실험이 아니다. 입력 앞에 mode 선택 바이트를 추가하지 않는다.

## 결과 자료 읽기

- 파일별 line/branch/function/region은 LLVM의 파일 summary를 사용한다.
- 함수 목록은 full `llvm-cov export`의 계측 record별 count와 위치를 보존한다. C++ 템플릿 인스턴스/중복 record를 임의로 합치지 않으므로 LLVM의 source function 분모와 record 수는 다를 수 있다.
- `unexecuted-functions.csv`는 **이 프로파일에서 count=0인 계측 record**다. 어떤 입력으로도 도달 불가능하다는 증명이 아니다.
- 고정 SN12 타깃에서 SN18 전용 함수, RX parser에서 TX packing/쓰기 helper가 실행되지 않는 것은 먼저 역할 범위와 대조한다. 모든 0을 새 RX 하니스의 결함이나 채워야 할 목표로 취급하지 않는다.
- 계측 export에 없는 엔티티 파일/함수는 숫자 0으로 채우지 않는다. 아래의 소스 기반 후속 경로 목록으로 분리한다.
- 파일 분모는 **해당 바이너리에 포함된 코드**다. 전체 MAC/RLC 구현의 몇 %를 검사했다는 수치로 사용하지 않는다. libFuzzer `cov/ft` 및 H10 파서 수용률도 별도 지표다.
- FA 바이너리에 같은 고정 corpus를 재생한 결과는 변형 전략의 효과 비교가 아니다. FA 통계적 우열·포화·오류 발견 확률은 R4의 반복 실험에서 다룬다.

파일·함수 결과와 실제 실행 결과 요약은 이 디렉터리의 `results/`에 둔다. 원본 export, profile, 로그 및 corpus는 새 `out/coverage-map-20261115/` 아래에 보존하고 커밋하지 않는다.

측정표와 검증 요약은 [results/README.md](results/README.md), 시드 기준선은 [파일별 CSV](results/seed/files.csv)·[함수별 CSV](results/seed/functions.csv)·[미실행 함수 CSV](results/seed/unexecuted-functions.csv)로 확인한다.

추가 탐색에서 얻은 각 base 타깃의 corpus를 동결한 뒤 **같은 corpus를 baseline/FA 14개 coverage 바이너리에 재생**한다. FA로 진화한 corpus와 비교하는 실험이 아니다. 60초·1회는 포화나 통계적 유의성을 주장하기 위한 예산이 아니며, 이 시점의 미실행 경로 목록을 보완하기 위한 조건이다.

<a id="deep-path-handoff"></a>

## ②·③ 담당자에게 넘길 깊은 경로

아래 위치는 OCUDU pin 기준이며 전체 함수 목록이 아닌 **다음 하니스의 관찰 후보**다. 실제 export에 없는 경로는 “미계측/미링크”로 관리하고 현재 coverage 분모에 넣지 않는다.

이번 14개 coverage 바이너리의 `nm --defined-only --demangle` 검사에서 해당 레이어의 `rlc_rx_um_entity::`/`rlc_rx_am_entity::`, `pdu_rx_handler::`/`mac_ul_processor::` 정의 심벌은 없었다([검사 결과](results/entity-symbol-audit.json)). coverage 파일 목록에서도 해당 구현 파일이 없었다. 아래 경로를 count=0 함수 CSV에 인위적으로 추가하지 않았다.

| 우선 경로 | 소스의 관찰 후보 | 담당자가 추가할 때 확인할 증거 |
|---|---|---|
| UM 실제 RX (②) | `lib/rlc/rlc_rx_um_entity.cpp`: `handle_pdu`(40), `handle_segment_data_sdu`(270) | 실제 엔티티 초기화→PDU 입력→수신/폐기 분기. 단일 PDU 파서 하니스와 구분 |
| UM 재조립·상태 (③) | 같은 파일의 `store_segment`(309), `update_segment_inventory`(387), `on_expired_reassembly_timer`(448) | 유한한 PDU 시퀀스·순서/중복/분할·시간 진행 후 함수/branch 도달, SDU 관찰. 시퀀스 간 리셋 검증 |
| AM RX (② 이후 확장) | `lib/rlc/rlc_rx_am_entity.cpp`: `handle_pdu`(76), `handle_data_pdu`(108), `handle_segment_data_sdu`(357), `store_segment`(396) | AM entity와 notifier/상태 구성. 현재 AM 헤더 parser 호출만으로 도달하지 않음 |
| AM 상태 보고·타이머 | 같은 파일의 `refresh_status_report`(553), `on_expired_status_prohibit_timer`(689), `on_expired_reassembly_timer`(697) | STATUS 바이트 `unpack`과 실제 RX 상태 보고 생성/타이머 실행을 구분 |
| MAC 수신/전달 (② 이후 확장) | `lib/mac/mac_ul/pdu_rx_handler.cpp`: `handle_rx_pdu`(74), `handle_rx_subpdus`(144), `handle_sdu`(159), `handle_mac_ce`(215) | UE/LCID 문맥과 callback 연결. 기존 하니스의 `unpack`+개별 CE decoder와 실제 수신 dispatch를 구분 |

②·③ 담당자는 구현 후 사용한 커밋, OCUDU patch 유무, 초기화/리셋 방식, 시간 이벤트, 시드·corpus 및 빌드 조건을 같이 전달하면 된다. 발견 오류의 triage→원인→패치→회귀는 해당 하니스 담당이 맡는다. 이 PR의 표는 하니스 구현 완료나 새 취약점 발견 보고가 아니다.

## 11/23 재측정 방법

1. 이 기준선의 OCUDU pin·compiler·빌드 옵션·skip 정책·입력 상한·실행 예산을 유지한다. 달라지면 별도 조건으로 표시한다.
2. **공통 파서 파일 집합**에서는 같은 분모의 covered/total과 증감으로 비교한다. 원래 단일 raw PDU를 시퀀스에 넣는 방법을 먼저 정하고, 다른 입력 프레이밍을 같은 corpus라고 부르지 않는다.
3. **새 entity/재조립 파일 집합**은 새로 포함된 함수와 실제 도달 함수·branch를 따로 보고한다. 분모가 늘어난 전체 %의 하락을 품질 저하라고 해석하지 않는다.
4. 결과가 없는 경로를 0으로 추정하지 않는다. 미포함·계측됐지만 미실행·실행됐지만 일부 branch 미도달을 구분한다.
5. 미도달 목록에서 우선 경로가 해소되었는지 확인한 뒤 커버리지 전/후 표와 [OAI 부착점 검토](OAI-entrypoint-review.md)를 교수님 피드백 요청 자료로 정리한다.

## 실행·분석 도구

분석 CLI와 입력 검증 범위는 [TOOL.md](TOOL.md)에 있다. 기존 `runner/coverage.py`나 R4의 coverage 시간 곡선 코드를 수정하지 않고 R3 문서 아래에 수집·분석 도구를 둔다. 실제 소스 빌드는 아래와 같이 고정한다.

```sh
cd /tmp/r3-coverage-source
OCUDU_FUZZ_SKIP_KNOWN=1 REQUIRE_FIELD_AWARE=ON \
  BUILD_MODE=coverage BUILD_DIR=/tmp/r3-coverage-20261115 JOBS=4 \
  bash scripts/build.sh

# 분석 코드는 PR checkout에서 실행하고, 빌드 소스는 --repo로 지정한다.
python3 docs/roles/R3-rlc/coverage-map/collect.py \
  --repo /tmp/r3-coverage-source --cov-build /tmp/r3-coverage-20261115 \
  --phase seed --out out/coverage-map-new/seed
python3 docs/roles/R3-rlc/coverage-map/analyze.py \
  --manifest out/coverage-map-new/seed/manifest.json \
  --output out/coverage-map-new/seed-map
```

기준 소스에는 이 PR 도구가 없을 수 있으므로 두 번째 명령부터는 도구가 있는 PR checkout의 루트로 이동한다. 결과 디렉터리는 매번 새 이름을 사용한다.

추가 탐색은 같은 기준 소스에서 다음처럼 수행했다. 빌드·selftest를 마친 뒤 탐색을 실행하며, 탐색 중 다른 빌드나 비교 캠페인을 동시에 돌리지 않았다.

```sh
cd /tmp/r3-coverage-source
OCUDU_FUZZ_SKIP_KNOWN=1 REQUIRE_FIELD_AWARE=ON \
  BUILD_MODE=fuzz BUILD_DIR=/tmp/r3-fuzz-20261115 JOBS=4 \
  bash scripts/build.sh
SELFTEST_ALLOW_CUT=0 bash runner/selftest.sh /tmp/r3-fuzz-20261115
python3 runner/run.py --build-dir /tmp/r3-fuzz-20261115 \
  --targets mac_ul_sch_pdu_fuzzer rlc_um_data_sn6_fuzzer rlc_um_data_sn12_fuzzer \
    rlc_am_data_sn12_fuzzer rlc_am_data_sn18_fuzzer \
    rlc_am_status_sn12_fuzzer rlc_am_status_sn18_fuzzer \
  --time 60 --parallel 2 --seed 161100 --timeout 5 --rss-limit-mb 2048 \
  --max-len 4096 --libfuzzer-arg=-len_control=100 --mode baseline \
  --out /tmp/r3-map-runs-20261115 --run-id baseline60
```

러너의 각 `<binary>/corpus/`를 새 `<corpus-root>/<base-binary>/`로 복사·동결하고 `collect.py --phase grown --corpus-root <corpus-root>`로 재생한다. 수집 도구는 FA 전용 corpus로 자동 전환하지 않으며 두 바이너리의 입력 목록·해시가 동일함을 기록한다. 결과를 비교할 때는 재생 파일 수와 탐색 엔진의 메모리 내 최소 corpus 수가 다를 수 있음을 주의한다.
