#pragma once
// Two-layer runtime guard: data-side volatile guards + code-side magic
// constants embedded in guard functions (CRC32 fingerprint of their
// prologue). Audit 2026-11-28 NOVO: the data-side magics used to be four
// fixed .data constants (0xDEADBEEFCAFEBABE, 0xBADC0FFEE0DDF00D, ...),
// compared XOR-to-zero against the same immediate literals re-used in
// four decoy stubs — a dead giveaway for static search. Now install()
// seeds g_canary with four nondeterministic 64-bit values from __rdtsc()
// + mixer at process boot, mirrors them to g_expected, and verify_data
// compares the two arrays; no compile-time magics remain in .text or
// .data. The code-side trap_* functions still carry distinct per-trap
// constants (needed to defeat COMDAT folding) but those constants no
// longer match the data-side magics, so the audit's "same magic in .data
// and in the four trap stubs" cross-reference pattern is broken.

#include <cstdint>

namespace canary {

void install();
bool verify_data();

uint32_t code_fingerprint();
bool     verify_code(uint32_t baseline);

uint64_t trap_a();
uint64_t trap_b();
uint64_t trap_c();
uint64_t trap_d();

} // namespace canary
