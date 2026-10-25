// MAC UL-SCH field resolve (owner: R2). 공통 로더·연산자는 mutation/common, resolve는 계층별(v2).
#pragma once

#include "ocudu_mutate/mutate.h"
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ocudu_mutate {

// raw UL-SCH PDU 바이트를 subPDU 체인으로 순회하며 각 subheader의 R/F/LCID와 (존재 시) L의
// 절대 bit offset을 확정. kind/priority는 전달된 static 스키마(subheader.fields)에서 가져옴.
std::vector<ResolvedField> mac_resolve(const uint8_t* data, size_t size, const Schema& static_schema);

// schemas/mac_ulsch_schema.json 텍스트 → Schema(fields + MAC resolve 바인딩).
Schema make_mac_schema(const std::string& json_text);

} // namespace ocudu_mutate
