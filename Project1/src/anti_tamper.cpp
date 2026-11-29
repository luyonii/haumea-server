#include "anti_tamper.h"
#include "dynapi.h"
#include "obfstr.h"
#include "watermark.h"

#include <Windows.h>

extern "C" IMAGE_DOS_HEADER __ImageBase;

namespace anti_tamper {

static uint32_t crc32_buf(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b)
            crc = (crc >> 1) ^ (0xEDB88320u & -static_cast<int32_t>(crc & 1));
    }
    return crc ^ 0xFFFFFFFFu;
}

uint32_t text_section_crc32() {
    auto mod = reinterpret_cast<uint8_t*>(&__ImageBase);
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(mod);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return SENTINEL_NOT_FOUND;

    auto nt = reinterpret_cast<IMAGE_NT_HEADERS*>(mod + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return SENTINEL_NOT_FOUND;

    // Guard NumberOfSections and section-table bounds. Two tampered bytes in
    // FileHeader could otherwise force OOB section-header reads and crash scan.
    const WORD num_sections = nt->FileHeader.NumberOfSections;
    if (num_sections == 0 || num_sections > 96) return SENTINEL_NOT_FOUND;
    const DWORD sec_tbl_off = dos->e_lfanew
        + static_cast<DWORD>(FIELD_OFFSET(IMAGE_NT_HEADERS, OptionalHeader))
        + nt->FileHeader.SizeOfOptionalHeader;
    const DWORD sec_tbl_end = sec_tbl_off + num_sections * sizeof(IMAGE_SECTION_HEADER);
    if (sec_tbl_end < sec_tbl_off) return SENTINEL_NOT_FOUND; // overflow
    if (sec_tbl_end > nt->OptionalHeader.SizeOfHeaders) return SENTINEL_NOT_FOUND;

    // Pass 1: match section name ".text".
    auto sec = IMAGE_FIRST_SECTION(nt);
    auto tag = OBF(".text");
    for (WORD i = 0; i < num_sections; ++i, ++sec) {
        bool eq = true;
        for (int k = 0; k < 5; ++k)
            if (sec->Name[k] != static_cast<BYTE>(tag.c_str()[k])) { eq = false; break; }
        if (!eq || sec->Name[5] != 0) continue;

        auto base = mod + sec->VirtualAddress;
        auto len  = sec->Misc.VirtualSize;
        return crc32_buf(base, len);
    }

    // Pass 2: fall back to first executable code section (renamed-section case).
    const DWORD exec_mask = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE;
    sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < num_sections; ++i, ++sec) {
        if ((sec->Characteristics & exec_mask) == exec_mask) {
            auto base = mod + sec->VirtualAddress;
            auto len  = sec->Misc.VirtualSize;
            return crc32_buf(base, len);
        }
    }
    return SENTINEL_NOT_FOUND;
}

// Resolve the .text (or first CNT_CODE|MEM_EXECUTE) section and invoke `fn`
// with its base pointer and length. Centralises the PE-header walk so
// text_section_crc32 and text_section_sha256 cannot drift. Returns the value
// `fn` returned, or `fallback` if the section could not be located.
template <typename Fn>
static auto with_text_section(Fn fn, decltype(fn(nullptr, 0)) fallback)
    -> decltype(fn(nullptr, 0))
{
    auto mod = reinterpret_cast<uint8_t*>(&__ImageBase);
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(mod);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return fallback;

    auto nt = reinterpret_cast<IMAGE_NT_HEADERS*>(mod + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return fallback;

    const WORD num_sections = nt->FileHeader.NumberOfSections;
    if (num_sections == 0 || num_sections > 96) return fallback;
    const DWORD sec_tbl_off = dos->e_lfanew
        + static_cast<DWORD>(FIELD_OFFSET(IMAGE_NT_HEADERS, OptionalHeader))
        + nt->FileHeader.SizeOfOptionalHeader;
    const DWORD sec_tbl_end = sec_tbl_off + num_sections * sizeof(IMAGE_SECTION_HEADER);
    if (sec_tbl_end < sec_tbl_off) return fallback;
    if (sec_tbl_end > nt->OptionalHeader.SizeOfHeaders) return fallback;

    auto sec = IMAGE_FIRST_SECTION(nt);
    auto tag = OBF(".text");
    for (WORD i = 0; i < num_sections; ++i, ++sec) {
        bool eq = true;
        for (int k = 0; k < 5; ++k)
            if (sec->Name[k] != static_cast<BYTE>(tag.c_str()[k])) { eq = false; break; }
        if (!eq || sec->Name[5] != 0) continue;
        return fn(mod + sec->VirtualAddress, sec->Misc.VirtualSize);
    }

    const DWORD exec_mask = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE;
    sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < num_sections; ++i, ++sec) {
        if ((sec->Characteristics & exec_mask) == exec_mask)
            return fn(mod + sec->VirtualAddress, sec->Misc.VirtualSize);
    }
    return fallback;
}

bool text_section_sha256(uint8_t out[32]) {
    return with_text_section(
        [out](const uint8_t* base, size_t len) -> bool {
            return watermark::sha256(base, len, out);
        },
        false);
}

// Resolve `.rdata` and hand its mapped bytes to `fn`. Unlike `.text`, there is
// no fall-back (an executable renamed its .text but still generates a .rdata
// pair would be fingerprinted separately), so a missing `.rdata` returns
// `fallback` directly.
template <typename Fn>
static auto with_rdata_section(Fn fn, decltype(fn(nullptr, 0)) fallback)
    -> decltype(fn(nullptr, 0))
{
    auto mod = reinterpret_cast<uint8_t*>(&__ImageBase);
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(mod);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return fallback;

    auto nt = reinterpret_cast<IMAGE_NT_HEADERS*>(mod + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return fallback;

    const WORD num_sections = nt->FileHeader.NumberOfSections;
    if (num_sections == 0 || num_sections > 96) return fallback;
    const DWORD sec_tbl_off = dos->e_lfanew
        + static_cast<DWORD>(FIELD_OFFSET(IMAGE_NT_HEADERS, OptionalHeader))
        + nt->FileHeader.SizeOfOptionalHeader;
    const DWORD sec_tbl_end = sec_tbl_off + num_sections * sizeof(IMAGE_SECTION_HEADER);
    if (sec_tbl_end < sec_tbl_off) return fallback;
    if (sec_tbl_end > nt->OptionalHeader.SizeOfHeaders) return fallback;

    auto sec = IMAGE_FIRST_SECTION(nt);
    auto tag = OBF(".rdata");
    for (WORD i = 0; i < num_sections; ++i, ++sec) {
        bool eq = true;
        for (int k = 0; k < 6; ++k)
            if (sec->Name[k] != static_cast<BYTE>(tag.c_str()[k])) { eq = false; break; }
        if (!eq || sec->Name[6] != 0) continue;
        return fn(mod + sec->VirtualAddress, sec->Misc.VirtualSize);
    }
    return fallback;
}

bool rdata_section_sha256(uint8_t out[32]) {
    return with_rdata_section(
        [out](const uint8_t* base, size_t len) -> bool {
            return watermark::sha256(base, len, out);
        },
        false);
}

bool verify(uint32_t baseline) {
    // Sentinel baseline means the initial snapshot failed — treat as tamper.
    if (baseline == SENTINEL_NOT_FOUND) return false;
    return text_section_crc32() == baseline;
}

} // namespace anti_tamper
