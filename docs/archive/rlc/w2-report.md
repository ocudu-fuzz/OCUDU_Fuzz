# R3 · W2 보고 (10/12 목표)

> 2026-10-19 후속: 최신 main 반영, H10·공통 빌드 연동 및 Linux 실행 검증 완료함. 현재 결과는 [리뷰 대응 검증 기록](review-validation-2026-10-19.md)에 정리함. 아래 내용은 2026-10-10 당시의 작업 기록임.

작성·검증일: 2026-10-10 · 담당: R3 (@wjdalswl) · OCUDU: `dev@ef6f83ce1c`

## 결과

R3 W2의 세 가지 작업인 RLC 스키마 작성, mutation API 적용 검토, UM/AM 하니스 착수를 수행했다. R4 config 반영·팀 API 확정·R1 빌드 등록은 별도 대기이며, W3 E2E 완료로 기록하지 않는다.

| 목표 | 수행한 일 | 남은 팀 의존성 |
|---|---|---|
| RLC 필드 스키마 / config RLC entry | [A-03 JSON](../../../schemas/rlc_pdu_schema.json)에 6 profile, SI 조건별 header, STATUS 반복 확장을 작성. [R4 인계안](config-entry-handoff.md)에 실제 entry/profile/binary 매핑 제공 | R4 소유 `config_schema.json` 반영 및 P2 확정 |
| mutation API RLC 적용 검토 | [P5 검토](mutation-api-review.md)에 raw PDU·resolver·정수 경계·반복 구조·config 계약 검토. 다른 브랜치 초안과 main의 확정 상태 구분 | R2·R4 공통 API 확정 및 loader/RNG/ResolvedField 계약 |
| RLC UM/AM 하니스 착수 | [R3 하니스](../../../harness/rlc/README.md)에 3 parser family × 2 SN = 6 target, CMake fragment, seed 생성기, syntax 검사 제공 | R1 Linux/Clang/libFuzzer 및 지원 라이브러리, 공통 CMake 등록/P4 |

## 검증 결과

| 검사 | 결과 | 의미 |
|---|---|---|
| 고정 upstream 헤더 기반 C++17 문법 검사 | 7/7 통과: 6 target 조합 + STATUS `.cpp` | 실제 함수 signature/include/type 확인. 링크/실행 증거는 아님 |
| `check_schema.py` | 6 tests 통과 | 6 profile 비트 영역, SI별 길이·SN/SO 존재, 알려진 data/STATUS header, 절단 prefix 및 E2/E3 길이 검증 |
| 표준 노트 예시 | 12개 기대 필드/길이/NACK 수 일치 | 표준 전사의 작은 wire 예시 일관성 확인 |
| seed 생성·manifest | 64개 / 6 target, empty seed 6개 포함. 모든 hex/길이/SHA-256 일치 | 합성 corpus 생성 확인. 파서 실행 결과·정상 protocol 상태를 의미하지 않음 |
| 독립 소스 검토 | CMake 외부 include 경로 누락 발견 후 수정 | upstream external/fmt를 명시하여 형제 디렉터리 통합 조건 보완 |
| 소유권 검사 | 기존 변경은 R3 README 2개, 새 파일은 R3 경로 및 A-03만 | R1/R2/R4/공통 계약·main 문서 보존 |

재검증 명령(저장소 루트):

```sh
python3 schemas/tools/check_rlc_schema.py
python3 harness/rlc/check_syntax.py --ocudu-source /absolute/path/to/ocudu-ef6f83ce1c
python3 harness/rlc/generate_seeds.py --output /tmp/r3-rlc-seeds-new
```

실제 수행 환경은 macOS/Apple Clang 17. 이 호스트의 CMake/libFuzzer runtime 부재와 OCUDU 지원 코드의 Linux 의존성으로 링크·libFuzzer 실행·ASan/UBSan runtime·coverage는 검증하지 못했다. 원본 소스에 macOS 우회 패치나 stub을 추가하지 않았다. 실행수/초, coverage 수치, crash 수치, state-aware 효과는 측정하지 않았다.

## 핵심 검토 내용

- UM full SDU는 SN 설정과 무관하게 1-byte header이며 SN/SO가 없다. SO의 존재는 SI=last/middle 조건으로 결정한다.
- AM18은 표준 옵션이다. R4 초안의 “비표준” 설명과 AM data 함수 위치는 R3 인계안에서 정정 제안했다.
- STATUS는 data와 별도 구조다. E1 NACK chain 및 E2/E3 선택 확장 때문에 resolver가 동적 offset과 남은 길이를 처리해야 한다.
- 파서 `false`는 정상 거부이다. raw input을 하니스에서 먼저 필터링하지 않는다. R 비트의 표준 수신 규칙과 현재 구현의 검사를 분리한다.
- 공통 mutation 엔진과 R4 config schema를 중복 구현하거나 직접 수정하지 않았다.

## 체크 제안과 대기

- [x] RLC 필드 스키마 초안 및 R4 entry 인계안 작성
- [x] mutation API RLC 적용 검토
- [x] RLC UM/AM 하니스 착수(소스·문법 검사)
- [ ] R4 `config_schema.json`에 인계안 반영 확인
- [ ] P4/P5 합의 및 공통 빌드/러너/엔진 통합
- [ ] W3: 실제 Linux에서 6 target seed replay·libFuzzer·sanitizer E2E 검증

공식 마일스톤 체크·합의 상태 변경은 하지 않았다. 노션은 공개 읽기만 가능했고 연결 도구에서 해당 페이지를 찾지 못해 R3 보고 본문을 여기 준비했다. 노션 DB의 상태를 ‘제출’로 바꾸거나 체크박스를 갱신했다고 주장하지 않는다. 발견된 크래시·민감한 재현 자료는 이 보고에 없다.
