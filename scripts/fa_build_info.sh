# Sourced by scripts/build.sh (and tests): print build_info lines (key=value) for the field-aware binaries, the
# known-crash skip (H7, D18 9) and the schema files (#50).
#
# print_fa_mutators: one line per field-aware binary.
# Input: harnesses/field_aware.tsv written by harness/common (columns name, mutator_sources, mutator_libs).
# An empty column is written as '-' because bash `read` with a tab IFS merges empty fields.
print_fa_mutators() {
    local tsv=$1 fa_name fa_src fa_libs
    [[ -f "${tsv}" ]] || return 0
    while IFS=$'\t' read -r fa_name fa_src fa_libs; do
        if [[ -n "${fa_name}" && "${fa_name}" != "name" ]]; then
            if [[ "${fa_src}" == "-" ]]; then fa_src=""; fi
            if [[ "${fa_libs}" == "-" ]]; then fa_libs=""; fi
            echo "fa_mutator.${fa_name}=sources:${fa_src} libs:${fa_libs}"
        fi
    done < "${tsv}"
}

# Mirrors harness/mac/CMakeLists.txt: `if(DEFINED ENV{OCUDU_FUZZ_SKIP_KNOWN})` is ON when the variable is defined at
# all, even as "0" or an empty string. cmake and this function must use the same "defined" test.
#   skip_known=ON|OFF                what the build did
#   skip_known_env=<raw value>|unset what the build saw
print_skip_known() {
    if [[ -n "${OCUDU_FUZZ_SKIP_KNOWN+x}" ]]; then
        echo "skip_known=ON"
        echo "skip_known_env=${OCUDU_FUZZ_SKIP_KNOWN}"
    else
        echo "skip_known=OFF"
        echo "skip_known_env=unset"
    fi
}

# #50 (R2 request): schema files behind the field-aware mutators (MAC reads at run time, RLC bakes at build time). Argument: repo root.
#   mac_schema_default=<path>      OCUDU_MUTATE_MAC_SCHEMA_DEFAULT compiled into mac_ul_sch_pdu_fa_fuzzer by
#                                  harness/mac/CMakeLists.txt (env OCUDU_MUTATE_MAC_SCHEMA overrides it at run time)
#   schema_sha256.<file>=<64 hex>  sha256 of every <root>/schemas/*.json (generic: no per-layer list to keep in sync)
# The hash is taken at build time. MAC FA binary reads its schema file at startup (env may override), so the hash
# can differ from the schema actually used; RLC FA bakes rlc_pdu_schema.json into generated layout headers at build
# time (CMake DEPENDS), so its hash identifies the compiled layout and there is no RLC default/override line.
print_schema_info() {
    local root=$1 f hash
    # Must stay in sync with the OCUDU_MUTATE_MAC_SCHEMA_DEFAULT definition in harness/mac/CMakeLists.txt
    # ("${OCUDU_FUZZ_ROOT}/schemas/mac_ulsch_schema.json"); build.sh passes -DOCUDU_FUZZ_ROOT="${ROOT}", so root == OCUDU_FUZZ_ROOT.
    # test_targets.py checks that CMake line.
    local mac="${root}/schemas/mac_ulsch_schema.json"
    if [[ -f "${mac}" ]]; then echo "mac_schema_default=${mac}"; fi
    for f in "${root}"/schemas/*.json; do
        [[ -f "${f}" ]] || continue
        hash=$(sha256sum "${f}" | cut -d' ' -f1) || hash=unavailable
        echo "schema_sha256.$(basename "${f}")=${hash}"
    done
}
