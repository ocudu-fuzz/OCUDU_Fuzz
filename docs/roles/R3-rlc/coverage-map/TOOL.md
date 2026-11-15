# Coverage export 분석 도구

## 재생과 원자료 수집

Linux의 깨끗한 project/OCUDU checkout과 이미 완료된 coverage 빌드에서 실행한다.
`collect.py` 자체는 빌드하거나 원본 코드를 변경하지 않는다.

```sh
python3 docs/roles/R3-rlc/coverage-map/collect.py \
  --repo /tmp/r3-coverage-source --cov-build /tmp/r3-coverage-20261115 \
  --out /tmp/new-seed-coverage --phase seed
python3 docs/roles/R3-rlc/coverage-map/analyze.py \
  --manifest /tmp/new-seed-coverage/manifest.json --output /tmp/new-seed-map
```

기본 입력은 `<repo>/corpus/<layer>/<baseline-binary>/`다. README·Markdown·숨김 파일은 제외한다.
`--corpus-root /path --phase grown`을 쓰면 `/path/<baseline-binary>/`만 읽는다.
같은 타깃의 baseline/FA에 정확히 같은 입력을 명시적 파일 인수로 전달하며 FA 이름으로 경로를 대체하지 않는다.
실행은 `-runs=1` 고정 재생이고 corpus를 확장하는 퍼징이 아니다. 입력은 읽기만 한다.
각 프로세스의 profile 디렉터리는 분리하고, 한 번이라도 replay/LLVM 명령이 실패하면 재시도 없이 중단한다.
실패 산출물은 `provenance.json`의 `status=incomplete`로 남으며 완료 manifest를 만들지 않는다.

`provenance.json`에는 명령·종료코드·시각, Git commit, LLVM 버전, 바이너리·시드·빌드 정보 해시를 남긴다.
전체 추적 소스 해시는 `source-hashes.json`, 원 export·profile·로그는 지정한 out에만 둔다.
수집 완료 전에 소스·입력 corpus·바이너리·빌드 메타데이터의 불변성을 재확인한다.
기존 출력, source 영역, build/corpus 내부에 출력하려는 경로를 거부한다.
타깃 실행에 상속된 LLVM profile 및 H10/H11 통계 파일 경로는 제거하여 다른 실행의 결과를 덮어쓰지 않는다.

## JSON 분석

`analyze.py`는 Python 표준 라이브러리만 사용하며, 타깃을 실행하지 않는다.
LLVM 18의 **full** `llvm-cov export` JSON(version `2.0.1`)을 입력으로 받는다.
`-summary-only` 또는 `-skip-functions` 출력은 함수 목록이 없어 거부한다.

```sh
python3 docs/roles/R3-rlc/coverage-map/analyze.py \
  --export out/new-run/um6.export.json --label um6-seeds \
  --scope lib/rlc --source-root /workspace/third_party/ocudu \
  --output out/new-run/um6-map
```

`--source-root`는 export에 기록된 **빌드 당시 OCUDU 절대 경로**다.
분석하는 호스트의 checkout 경로가 다르더라도 기록된 경로를 지정한다.
스코프는 정확히 `lib/mac` 또는 `lib/rlc`다. 경로는 POSIX 방식으로 정규화한다.
다른 checkout의 같은 파일명이나 `lib/rlc_extra`를 일치로 취급하지 않는다.
대상 파일 요약 또는 정의 함수가 하나도 없으면 오류로 종료한다.

여러 export는 manifest로 지정할 수 있다. path는 manifest 파일 기준이며 label은 고유해야 한다.
각 export/data 항목은 별도로 유지하고 측정값을 합쳐 하나의 coverage로 만들지 않는다.

```json
{
  "source_root": "/workspace/third_party/ocudu",
  "exports": [
    {"label": "um6-seeds", "path": "um6.export.json", "scope": "lib/rlc"},
    {"label": "mac-seeds", "path": "mac.export.json", "scope": "lib/mac"}
  ]
}
```

```sh
python3 docs/roles/R3-rlc/coverage-map/analyze.py \
  --manifest out/new-run/exports.json --output out/new-run/maps
python3 -B -m unittest discover -s docs/roles/R3-rlc/coverage-map -p 'test_*.py' -v
```

선택적으로 `--demangler /usr/lib/llvm-18/bin/llvm-cxxfilt`를 지정한다.
mangled 이름은 항상 원문으로 보존하고 demangle 결과는 별도 열에 둔다.
출력 폴더가 이미 있으면 거부하며 모든 입력 검증이 끝나기 전에는 결과를 생성하지 않는다.

| 파일 | 내용 |
|---|---|
| `report.json` | 입력 해시·정의, 데이터별 합계, 파일별 요약, 모든 함수 record·region |
| `files.csv` | 파일별 line/branch/function/instantiation/region의 LLVM 요약 |
| `functions.csv` | 정의 위치·mangled 이름·execution count·record 식별자 |
| `unexecuted-functions.csv/json` | 해당 profile에서 execution count가 0인 record |

함수 행의 단위는 LLVM `data[].functions[]`의 **계측 record**다.
template specialization·중복 emit record·다른 export를 삭제하거나 합산하지 않는다.
`same_name_location_records`는 같은 data 항목에서 mangled name·정의 파일·경계 좌표가 같은 record 수일 뿐이다.
그 값이 커도 하나로 합쳐 호출 수를 더하거나 C++ 함수 개수로 바꾸지 않는다.
서로 다른 mangled specialization은 같은 source 위치라도 별개 record로 남는다.

LLVM 파일 요약의 `functions`와 `instantiations`는 별도로 보존한다.
report에는 record 수와 두 LLVM 합계의 차이도 표시한다. 둘이 같다는 가정을 하지 않는다.
파일 합계는 **그 export에서 계측된 파일 요약의 합**이며 저장소 전체의 분모가 아니다.
binary에 미링크된 함수는 이 도구로 열거할 수 없다. 실행되지 않은 계측 record와 분리해 소스 감사를 해야 한다.

primary file은 LLVM 18의 main-view 규칙으로 결정한다.
ExpansionRegion의 대상 파일을 제외한 첫 filename ID를 선택하므로 항상 `filenames[0]`인 것은 아니다.
함수의 정의 파일이 스코프 밖이고 스코프 안 파일을 macro로 참조할 뿐이면 함수 표에서 제외한다.
코드 region 좌표를 보존하며 함수 행의 경계는 primary file의 CodeRegion들을 감싸는 범위다.

`execution_count`는 LLVM이 내보낸 함수 실행 카운터다. 업무 입력 건수나 퍼저 전체 호출 수와 같다고 가정하지 않는다.
0은 **이 profile에서 관찰되지 않음**이며 도달 불가능, 취약함 또는 정상 동작을 증명하지 않는다.
원 export 해시만 이 도구가 확인한다. 바이너리·profile·corpus·source commit·빌드 옵션·실행 명령의
일치성은 측정 측의 별도 provenance manifest에 남겨야 한다.

형식·해석 근거:

- [LLVM 18.1.3 JSON exporter](https://github.com/llvm/llvm-project/blob/llvmorg-18.1.3/llvm/tools/llvm-cov/CoverageExporterJson.cpp)
- [LLVM 18.1.3 main-view 파일 및 instantiation groups](https://github.com/llvm/llvm-project/blob/llvmorg-18.1.3/llvm/lib/ProfileData/Coverage/CoverageMapping.cpp)
- [LLVM 18.1.3 함수/그룹 요약](https://github.com/llvm/llvm-project/blob/llvmorg-18.1.3/llvm/tools/llvm-cov/CoverageSummaryInfo.cpp)
