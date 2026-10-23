#!/usr/bin/env bash
# 러너·오라클이 계약(docs/contracts/harness-runner.md)대로 분류하는지 확인한다 (owner: R1).
# r1_contract_probe 에 오류 유형별 입력을 넣고, 종료코드·class·kind 가 계약표와 같은지 비교.
#
# 사용: ./runner/selftest.sh [BUILD_DIR]      (기본: build/fuzz)
#       SELFTEST_STRICT=1 ./runner/selftest.sh  종료코드 124 구제(아래)를 허용하지 않음
# 종료: 0 = 전부 일치, 1 = 불일치 있음
#
# 종료코드 124 + sanitizer_report_despite_timeout 경고(계약 §3.1)는 class·kind 가 맞으면 "OK*" 로 통과시킨다.
# 리포트 출력 도중 프로세스가 멈추는 환경(WSL2 실측)용 안전망이고, 그 환경에서는 실험 시간 예산이 깎인다.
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
printf "%-4s %-6s %-14s %-32s %s\n" mode exit class kind result
while IFS='|' read -r mode want_exit want_class want_kind; do
    [[ -z "${mode}" ]] && continue
    printf 'R1P:%s' "${mode}" > "${TMP}/${mode}"
    out=$(python3 "${ROOT}/oracle/triage.py" repro --binary "${PROBE}" --input "${TMP}/${mode}")
    read -r got_exit got_class got_kind salvaged < <(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["exit_code"], d["class"], d["kind"] or "-", int(any(w.startswith("sanitizer_report_despite_timeout") for w in d["warnings"])))' "${out}")
    [[ "${got_kind}" == "-" ]] && got_kind=""
    if [[ "${got_exit}" == "${want_exit}" && "${got_class}" == "${want_class}" && "${got_kind}" == "${want_kind}" ]]; then
        res="OK"
    elif [[ "${SELFTEST_STRICT:-0}" != "1" && "${got_exit}" == "124" && "${salvaged}" == "1" \
            && "${got_class}" == "${want_class}" && "${got_kind}" == "${want_kind}" ]]; then
        res="OK* (want exit ${want_exit}; 리포트 도중 멈춰 124 → 로그로 분류)"
        salvaged_count=$((salvaged_count + 1))
    else
        res="FAIL (want ${want_exit} ${want_class} ${want_kind})"
        fail=1
    fi
    printf "%-4s %-6s %-14s %-32s %s\n" "${mode}" "${got_exit}" "${got_class}" "${got_kind}" "${res}"
done <<< "${CASES}"

if [[ ${fail} -eq 0 && ${salvaged_count} -gt 0 ]]; then
    echo "✅ selftest 통과 (분류 일치). ⚠️ ${salvaged_count}건은 sanitizer/libFuzzer 리포트 도중 프로세스가 멈춰"
    echo "   러너가 강제 종료(124)한 뒤 로그로 분류함 (계약 §3.1). 이 환경에서는 크래시마다 남은 시간 예산을 잃으므로"
    echo "   비교 실험(runner/experiment.py)은 Docker/네이티브 Linux 에서 돌릴 것. 종료코드까지 확인: SELFTEST_STRICT=1"
elif [[ ${fail} -eq 0 ]]; then
    echo "✅ selftest 통과: 종료코드·분류가 계약과 일치"
else
    echo "❌ selftest 실패: 계약과 다른 항목이 있음" >&2
fi
exit ${fail}
