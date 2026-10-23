#!/usr/bin/env bash
# 러너·오라클이 계약(docs/contracts/harness-runner.md)대로 분류하는지 확인한다 (owner: R1).
# r1_contract_probe 에 오류 유형별 입력을 넣고, 종료코드·class·kind 가 계약표와 같은지 비교.
#
# 사용: ./runner/selftest.sh [BUILD_DIR]      (기본: build/fuzz)
# 종료: 0 = 전부 일치, 1 = 불일치 있음
#
# 기본은 strict: 종료코드까지 계약과 같아야 한다.
# 리포트 출력 도중 프로세스가 멈추는 환경(WSL2 실측, 계약 §3.1)에서는 "cut 허용" 모드로 바꿔,
# 종료코드 124 + report_despite_kill 경고 + class·kind 일치를 "OK*" 로 통과시킨다.
#   - /proc/version 에 "microsoft" 가 있으면(WSL) 자동으로 cut 허용
#   - 그 밖의 환경에서 쓰려면 SELFTEST_ALLOW_CUT=1
#   - SELFTEST_ALLOW_CUT=0 이면 WSL 에서도 strict 를 강제
# cut 허용 모드로 통과해도 이 호스트에서는 종료코드 계약이 검증되지 않은 것이다 — runner/oracle 변경의 최종 확인은
# 네이티브 Linux 커널(그 위의 Docker 포함). Windows Docker Desktop(WSL2 백엔드)은 WSL2 커널을 공유하므로 해당 안 됨 의 strict 결과로 한다.
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BUILD_DIR=${1:-${ROOT}/build/fuzz}
PROBE="${BUILD_DIR}/harnesses/r1_contract_probe"
[[ -x "${PROBE}" ]] || { echo "ERROR: ${PROBE} 없음 → ./scripts/build.sh" >&2; exit 1; }

TMP=$(mktemp -d)
trap 'rm -rf "${TMP}"' EXIT

# mode | expected exit | expected class | expected kind
CASES="
N|0|ok|
A|86|sanitizer|asan:heap-buffer-overflow
F|86|sanitizer|asan:heap-use-after-free
U|86|sanitizer|ubsan:signed-integer-overflow
S|86|sanitizer|asan:segv
X|86|abort|asan:abrt
L|77|leak|lsan:leak
E|77|target_exited|libfuzzer:fuzz-target-exited
T|70|timeout|libfuzzer:timeout
M|71|oom|libfuzzer:out-of-memory
"

fail=0
salvaged_count=0
mode_name="strict (종료코드까지 비교)"
allow_cut=0
if [[ "${SELFTEST_ALLOW_CUT:-0}" == "1" ]]; then
    allow_cut=1; mode_name="cut 허용 (SELFTEST_ALLOW_CUT=1)"
elif [[ "${SELFTEST_ALLOW_CUT:-}" == "0" ]]; then
    mode_name="strict (SELFTEST_ALLOW_CUT=0 로 강제)"
elif grep -qi microsoft /proc/version 2>/dev/null; then
    allow_cut=1; mode_name="cut 허용 (WSL 자동 감지: /proc/version)"
fi
echo "selftest 모드: ${mode_name}"
printf "%-4s %-6s %-14s %-32s %s\n" mode exit class kind result
while IFS='|' read -r mode want_exit want_class want_kind; do
    [[ -z "${mode}" ]] && continue
    printf 'R1P:%s' "${mode}" > "${TMP}/${mode}"
    out=$(python3 "${ROOT}/oracle/triage.py" repro --binary "${PROBE}" --input "${TMP}/${mode}")
    read -r got_exit got_class got_kind salvaged < <(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["exit_code"], d["class"], d["kind"] or "-", int(any(w.startswith("report_despite_kill") for w in d["warnings"])))' "${out}")
    [[ "${got_kind}" == "-" ]] && got_kind=""
    if [[ "${got_exit}" == "${want_exit}" && "${got_class}" == "${want_class}" && "${got_kind}" == "${want_kind}" ]]; then
        res="OK"
    elif [[ ${allow_cut} -eq 1 && "${got_exit}" == "124" && "${salvaged}" == "1" \
            && "${got_class}" == "${want_class}" && "${got_kind}" == "${want_kind}" ]]; then
        res="OK* (want exit ${want_exit}; 리포트 도중 멈춰 124 → 로그로 분류)"
        salvaged_count=$((salvaged_count + 1))
    else
        res="FAIL (want ${want_exit} ${want_class} ${want_kind}; 모드: ${mode_name})"
        fail=1
    fi
    printf "%-4s %-6s %-14s %-32s %s\n" "${mode}" "${got_exit}" "${got_class}" "${got_kind}" "${res}"
done <<< "${CASES}"

if [[ ${fail} -eq 0 && ${salvaged_count} -gt 0 ]]; then
    echo "✅ selftest 통과 (분류 일치, ${mode_name}). ⚠️ ${salvaged_count}건은 sanitizer/libFuzzer 리포트 도중 프로세스가 멈춰"
    echo "   러너가 강제 종료(124)한 뒤 로그로 분류함 (계약 §3.1). 이 환경에서 run.py 는 타깃마다 첫 finding 에서"
    echo "   캠페인이 끝나고(deadline+grace 에 kill, 재시작 없음) 시간 지표가 무효라, experiment.py 는 기본으로 실패한다."
    echo "   비교 실험은 네이티브 Linux 커널(그 위의 Docker 포함). Windows Docker Desktop(WSL2 백엔드)은 WSL2 커널을 공유하므로 해당 안 됨 에서 돌릴 것."
    echo "   ⚠ 이 호스트에서는 종료코드 계약이 검증되지 않았다. runner/oracle 변경의 최종 확인은 네이티브 Linux 커널(그 위의 Docker 포함). Windows Docker Desktop(WSL2 백엔드)은 WSL2 커널을 공유하므로 해당 안 됨 의 strict 결과(SELFTEST_ALLOW_CUT=0)로."
elif [[ ${fail} -eq 0 ]]; then
    echo "✅ selftest 통과: 종료코드·분류가 계약과 일치 (${mode_name})"
else
    echo "❌ selftest 실패: 계약과 다른 항목이 있음" >&2
fi
exit ${fail}
