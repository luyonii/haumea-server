#pragma once
#include <cstdint>

namespace anti_tamper {

// Sentinel returned when no code section can be located (malformed PE, stripped
// headers). verify() treats a sentinel baseline as tamper-detected.
constexpr uint32_t SENTINEL_NOT_FOUND = 0xFFFFFFFFu;

// CRC32 of this process's .text section. Baseline must be captured AFTER
// relocations/anti-dump settle — call at the top of main (after
// anti_debug::hide_current_thread). Returns SENTINEL_NOT_FOUND if no code
// section can be identified (pass 1: name ".text"; pass 2: first section with
// CNT_CODE|MEM_EXECUTE).
uint32_t text_section_crc32();

// SHA-256 of this process's .text section, 32 bytes. Audit 2026-11-28 #4:
// CRC32 is forgeable (patch + 4-byte fix-up in a code cave restores the
// polynomial). Feeding the full SHA-256 of the actual .text bytes into the
// running_digest closes that collision path — reproducing the baseline now
// requires a full second-preimage on SHA-256. Returns false if no code
// section can be identified or the hashing API fails; on failure, `out` is
// deliberately NOT zeroed so the resulting running_digest still differs
// from the clean baseline (fail-closed via wrong-key on authenticate).
bool text_section_sha256(uint8_t out[32]);

// SHA-256 of this process's .rdata section, 32 bytes. Audit 2026-11-28 NOVO:
// selfhash covers only .text, leaving constant tables / strings / RTTI / vftable
// fixups in .rdata unprotected — an attacker could patch any of those without
// touching .text. Hashing .rdata binds those bytes into the running_digest the
// same way .text already is. Returns false if the section is absent or the
// hashing API fails; on failure `out` is NOT zeroed (fail-closed via
// wrong-key on authenticate, same policy as text_section_sha256).
bool rdata_section_sha256(uint8_t out[32]);

// Returns false if the current CRC differs from baseline, or if baseline is
// SENTINEL_NOT_FOUND (initial snapshot failed — treated as tamper).
bool verify(uint32_t baseline);

} // namespace anti_tamper
