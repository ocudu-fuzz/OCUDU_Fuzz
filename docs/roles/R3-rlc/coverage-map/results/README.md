# 2026-11-15 기준선 측정 결과

11/16까지의 ① 산출물: 측정 조건 고정, 기존 하니스 파일·함수 map, ②·③ 담당자용 빈 경로 목록, OAI 부착점 검토. 실행 조건·해석은 [상위 문서](../README.md)를 따른다.

## 시드 → baseline 60초 corpus 재생

각 행은 하나의 고정 프로파일이다. 같은 입력을 재생한 baseline/FA 두 바이너리의 아래 수치가 모두 같아 한 행으로 표시했다. FA 탐색 실험 결과가 아니다. 괄호는 **60초 corpus 재생 후**의 비율이다. 입력 수는 디스크의 실제 재생 파일 수이며 libFuzzer의 메모리 내 corpus 수와 구분한다.

| 프로파일 | 재생 입력 수(시드→60초) | line | branch | function |
|---|---:|---|---|---|
| `mac_ul_sch` | 13 → 286 | 177/274 → **216/274** (78.8%) | 74/152 → **92/152** (60.5%) | 25/40 → **26/40** (65.0%) |
| `rlc_um_data_sn6` | 8 → 13 | 36/129 → **39/129** (30.2%) | 17/38 → **18/38** (47.4%) | 2/5 → **2/5** (40.0%) |
| `rlc_um_data_sn12` | 9 → 15 | 48/129 → **54/129** (41.9%) | 25/38 → **27/38** (71.1%) | 2/5 → **2/5** (40.0%) |
| `rlc_am_data_sn12` | 9 → 12 | 37/136 → **37/136** (27.2%) | 14/30 → **14/30** (46.7%) | 2/11 → **2/11** (18.2%) |
| `rlc_am_data_sn18` | 10 → 14 | 45/136 → **45/136** (33.1%) | 18/30 → **18/30** (60.0%) | 2/11 → **2/11** (18.2%) |
| `rlc_am_status_sn12` | 14 → 128 | 150/527 → **177/527** (33.6%) | 42/138 → **62/138** (44.9%) | 10/25 → **10/25** (40.0%) |
| `rlc_am_status_sn18` | 14 → 116 | 153/527 → **180/527** (34.2%) | 42/138 → **62/138** (44.9%) | 10/25 → **10/25** (40.0%) |

- baseline 7개×60초×1회, 동시 타깃 2. 총 **72,437,488 cases**, finding 0, 인프라 오류 0, 모든 실행 timing_valid=true. 이 조건의 관찰이며 버그 부재나 포화를 입증하지 않는다.
- 시드와 grown corpus의 coverage replay 각각 **14/14 성공**. 기록된 소스·빌드 메타데이터·바이너리·입력 해시 전후 불변 검사가 모두 통과했다.
- 독립 분석 코드에서 각 export의 파일/함수 분모가 LLVM summary와 일치함을 확인했다. 이번 자료에는 template/중복 record로 인한 분모 차이가 없었지만, 분석기는 일반적으로 둘을 구분한다.
- 추가 탐색은 MAC/UM/STATUS의 기존 파서 분기를 더 실행했다. AM DATA의 covered 수는 이 시드 대비 늘지 않았다. RX 엔티티·재조립 구현은 여전히 바이너리와 coverage 파일 집합에 없다.
- 총 7개 타깃 수치를 합산해 전체 OCUDU coverage로 만들지 않는다. 타깃마다 겹치는 함수와 고정 설정이 있다.

## 미실행 함수와 심화 경로 인계

- [grown 미실행 함수 목록](grown/unexecuted-functions.csv): 각 프로파일/바이너리별 count=0 record와 실제 함수명·소스 위치. [전체 함수 목록](grown/functions.csv)에서 count>0도 함께 확인할 수 있다.
- 대표적인 RX 범위 밖 record: UM/AM header 쓰기 함수, STATUS `pack`/`trim` 계열, 현재 호출되지 않는 accessor. 고정 SN12에서 SN18 전용 unpack이 0인 경우처럼 **설정상 정상인 미실행**도 있다.
- 실제 심화 우선 대상은 [UM/AM RX·재조립·타이머·MAC 수신 dispatch 인계표](../README.md#deep-path-handoff)다. 이 함수들은 현재 0 record를 추가해서 해결할 대상이 아니라, ②·③ 하니스 연결 후 새 계측·도달 여부를 확인할 대상이다.
- [선택된 entity 심벌 부재 검사](entity-symbol-audit.json)와 파일 map을 함께 남겼다. 전체 source 함수 inventory를 생성한 것은 아니다.

## 제출한 근거와 로컬 원자료

| 자료 | 용도 |
|---|---|
| [seed/summary.json](seed/summary.json), [grown/summary.json](grown/summary.json) | 타깃별 LLVM 분모/분자, 계측 record 수, raw export 해시 |
| [seed/files.csv](seed/files.csv), [grown/files.csv](grown/files.csv) | 파일별 line/branch/function/instantiation/region |
| 각 단계의 `functions.csv`, `unexecuted-functions.csv` | 함수 정의 파일·위치·이름·count, 프로파일별 미실행 목록 |
| [seed/provenance.json](seed/provenance.json), [grown/provenance.json](grown/provenance.json) | 14개 binary/profile/export hash, 입력 파일 목록·hash, 실행 argv/종료코드, 소스·도구 버전 |
| [baseline60-run.json](baseline60-run.json), [baseline60-summary.json](baseline60-summary.json) | sanitizer 탐색의 조건과 실제 실행 결과; coverage replay와 구분 |
| [validation.json](validation.json) | 분석/수집 테스트 19/19, strict selftest 10/10, 빌드 결과 |
| [oai-validation.json](oai-validation.json) | 고정 OAI pin의 기존 UM test3/test13 예상 TEST 출력 일치와 실행 원문 hash |

원자료는 로컬 `out/coverage-map-20261115/seed-v2`, `seed-map-v2`, `grown`, `grown-map`, `baseline60`에 보존했다. 첫 `seed`/`seed-map`은 수집기 메타데이터 보완 전 실행이며, 제출 기준은 **seed-v2**다. 제출 JSON/CSV는 raw export에서 파생된 요약이며 원본 로그·profile·corpus는 커밋하지 않았다. `summary.json`은 전체 분석 report에서 `schema/definitions/provenance/inputs/datasets`를 추린 것이다. 원래 `report.json` 해시도 같이 보존했다.

## 검증과 한계

- Clang 18.1.3/Linux aarch64의 coverage·ASan/UBSan 빌드 모두 baseline/FA 14개가 등록·생성됐다.
- `python3 -m unittest discover -s docs/roles/R3-rlc/coverage-map -p 'test_*.py'`: 19/19 통과. 잘못된 scope, summary-only/손상 export, macro의 정의 파일 귀속, 실패한 replay, corpus 매핑 및 출력 덮어쓰기 관련 검사를 포함한다.
- `SELFTEST_ALLOW_CUT=0 bash runner/selftest.sh /tmp/r3-fuzz-20261115`: 종료코드/분류 10/10 일치.
- [OAI 검토](../OAI-entrypoint-review.md): 기존 UM 6비트 기본 사례 및 12비트 유실·타이머 사례의 빌드/TEST 출력 비교 통과. time-average/log stub을 사용했으며 OAI FA 이식·coverage·2-UE 격리는 미실행이다.
- 반복 1회·60초의 local baseline이다. R1 공식 M4, R3 #67 성능 검증, R4의 반복 FA 실험을 대체하지 않는다. 11/23에는 새 하니스의 공통 파서 범위와 새 entity 범위를 나눠 전후 비교한다.
