#pragma once
#include <cstdint>

namespace sentinel {

enum class action { continue_, abort_ };

struct report {
    uint32_t anti_debug      = 0;
    uint32_t anti_vm         = 0;
    uint32_t anti_hook       = 0;
    uint32_t tool_mask       = 0;
    bool     tamper_detected = false;
};

// Severity policy:
//   CRITICAL (abort): any anti_debug bit, any tool_mask bit, tamper, any hook.
//   WARN (continue):  anti_vm alone.
action scan(report& out);

bool start_monitor(uint32_t text_crc_baseline, uint32_t code_canary_baseline);
void stop_monitor();

// Boot-time detection masks accumulated by scan() via OR-fetch into
// file-scope atomics (sentinel.cpp). Readers (Main.cpp -> auth::authenticate's
// HKDF salt) must prefer these over the caller-side `report` struct: the
// struct is a stack local that a runtime patch can zero between scan() and
// the authenticate call, while the atomics live inside sentinel's
// translation unit and are set unconditionally before scan() returns — any
// patch attempt to skip the OR-fetch in scan() changes .text, invalidating
// the running_digest and triggering server-side rejection on login.
uint32_t boot_mask_anti_debug();
uint32_t boot_mask_anti_hook();
uint32_t boot_mask_tool_mask();
uint32_t boot_mask_anti_vm();

using scrub_cb = void (*)();
// Optional: called before terminate_silent() when the monitor trips.
void set_scrub_callback(scrub_cb cb);

// Nondeterministic silent abort. Audit 2026-11-28 #6: a single
// `sentinel_abort_silent` routine (one call, one jmp $) lets 1 bp or 1 patch
// neutralise every detection reaction at once. abort_silent() dispatches to
// one of several kill primitives based on RDTSC entropy — TerminateProcess,
// ExitProcess, RtlExitUserProcess, NtTerminateProcess, __fastfail, a NULL
// deref — each resolved via dynapi (no IAT entry). A random pre-abort delay
// from NtDelayExecution removes the deterministic "call -> jmp $" shape in
// the static listing. Attackers must bp every primitive, not just one.
[[noreturn]] void abort_silent();

// Reserved high bits of the sentinel_mask sent on the heartbeat telemetry
// channel. Low bits (< 0x10000000) stay free for anti_debug / anti_hook
// native bitmasks.
namespace bits {
constexpr uint32_t TAMPER      = 0x80000000u;
constexpr uint32_t CANARY_DATA = 0x40000000u;
constexpr uint32_t CANARY_CODE = 0x20000000u;
constexpr uint32_t SEH_FAULT   = 0x10000000u;

// WARN region (audit item #7): anti_vm detections are reported to the server
// as heartbeat telemetry but are NEVER a local trip and NEVER cause an auto-ban
// (per telemetry design doc: anti_vm alone is WARN, not CRITICAL — a legit
// virtualised Windows must not get banned). The 5 anti_vm bits (0..4) are
// shifted into a dedicated region that does not collide with anti_debug (0..9),
// anti_hook (0..15), or the CRITICAL high bits above. The server masks this
// region out of the ban decision; both sides must agree on these constants.
constexpr uint32_t WARN_ANTIVM_SHIFT = 16;
constexpr uint32_t WARN_ANTIVM_MASK  = 0x001F0000u; // bits 16..20
} // namespace bits

namespace detail {
// Pure composition of the sentinel_mask from the raw check results. Exposed
// so tests can pin the mapping without having to drive the full monitor.
uint32_t compose_sentinel_mask(uint32_t anti_debug_bits,
                               uint32_t anti_hook_bits,
                               bool tamper_fail,
                               bool canary_data_fail,
                               bool canary_code_fail,
                               bool seh_fault) noexcept;
} // namespace detail

} // namespace sentinel
