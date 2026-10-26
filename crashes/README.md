# crashes/ — 퍼징 크래시 재현 파일 모음 (raw, 커밋 안 함)

libFuzzer가 크래시/OOM/timeout을 만나면 재현 입력을 `-artifact_prefix` 위치에 떨군다.
홈·cwd에 흩어지지 않게 계층별로 여기 모은다.

## 사용
```bash
mkdir -p crashes/mac
OCUDU_MUTATE_MAC_SCHEMA=$PWD/schemas/mac_ulsch_schema.json \
  ./build/fuzz/harnesses/mac_ul_sch_pdu_fa_fuzzer -artifact_prefix=crashes/mac/ corpus/mac/seeds
# → crashes/mac/crash-<sha1> 로 저장. 재현: ./build/fuzz/harnesses/mac_ul_sch_pdu_fuzzer crashes/mac/crash-<sha1>
```
계층별 하위 폴더: `crashes/mac/`, `crashes/rlc/`.

## 보존 규칙
- 이 폴더의 파일은 `.gitignore` 처리(raw, 수가 많고 재현 가능).
- triage로 **대표 입력 1개**를 추린 뒤에만 `findings/` 로 옮겨 커밋(= 팀이 공유·추적하는 발견).

## 제안 (R1 러너)
러너가 캠페인마다 `-artifact_prefix=crashes/<layer>/<run-id>/` 를 기본으로 주면 수동 플래그 불필요.
