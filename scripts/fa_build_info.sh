# Sourced by scripts/build.sh (and tests): print one build_info line per field-aware binary.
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
