#!/usr/bin/env bash
# 러너·오라클이 계약(docs/contracts/harness-runner.md)대로 분류하는지 확인한다 (owner: R1).
# r1_contract_probe 에 오류 유형별 입력을 넣고, 종료코드·class·kind 가 계약표와 같은지 비교.
#
# 사용: ./runner/selftest.sh [BUILD_DIR]      (기본: build/fuzz)
# 종료: 0 = 전부 일치, 1 = 불일치 있음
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
printf "%-4s %-6s %-14s %-32s %s\n" mode exit class kind result
while IFS='|' read -r mode want_exit want_class want_kind; do
    [[ -z "${mode}" ]] && continue
    printf 'R1P:%s' "${mode}" > "${TMP}/${mode}"
    out=$(python3 "${ROOT}/oracle/triage.py" repro --binary "${PROBE}" --input "${TMP}/${mode}")
    read -r got_exit got_class got_kind < <(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["exit_code"], d["class"], d["kind"] or "")' "${out}")
    if [[ "${got_exit}" == "${want_exit}" && "${got_class}" == "${want_class}" && "${got_kind}" == "${want_kind}" ]]; then
        res="OK"
    else
        res="FAIL (want ${want_exit} ${want_class} ${want_kind})"
        fail=1
    fi
    printf "%-4s %-6s %-14s %-32s %s\n" "${mode}" "${got_exit}" "${got_class}" "${got_kind}" "${res}"
done <<< "${CASES}"

if [[ ${fail} -eq 0 ]]; then
    echo "✅ selftest 통과: 종료코드·분류가 계약과 일치"
else
    echo "❌ selftest 실패: 계약과 다른 항목이 있음" >&2
fi
exit ${fail}
