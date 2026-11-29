#include "canary.h"

#include <cstdint>
#include <cstddef>
#include <intrin.h>

namespace canary {

// ---- Data canaries ----
// Both arrays live in BSS and are seeded at install() from __rdtsc(). A
// static dumper that searched for the old fixed magics (0xDEADBEEFCAFEBABE
// etc.) finds nothing; the only way to spot the canary now is to notice
// two 32-byte arrays that compare equal — a much weaker signature than a
// known literal.
static volatile uint64_t g_canary[4]   = {};
static volatile uint64_t g_expected[4] = {};
static volatile uint64_t g_sink        = 0;

static uint64_t seed_mix(uint64_t x) {
    // Splitmix64 — deterministic from an entropy seed, avalanches bits so
    // the four slots don't share top/bottom nibbles with each other or
    // with the raw tsc.
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    x =  x ^ (x >> 31);
    return x;
}

void install() {
    uint64_t t = __rdtsc();
    for (int i = 0; i < 4; ++i) {
        uint64_t v = seed_mix(t ^ (static_cast<uint64_t>(i) * 0xA24BAED4963EE407ULL));
        g_canary[i]   = v;
        g_expected[i] = v;
        t = seed_mix(t);
    }
}

bool verify_data() {
    uint64_t acc = 0;
    acc |= g_canary[0] ^ g_expected[0];
    acc |= g_canary[1] ^ g_expected[1];
    acc |= g_canary[2] ^ g_expected[2];
    acc |= g_canary[3] ^ g_expected[3];
    return acc == 0;
}

// ---- Code canaries ----
// Each trap writes a distinct constant to the sink and returns it.
// noinline prevents the compiler from folding the body at the call site
// and dropping the literal from .text. The constants here deliberately
// no longer match the data-side canaries so a static searcher cannot
// cross-reference ".data magic -> trap stub" to find either side.
__declspec(noinline) uint64_t trap_a() { g_sink ^= 0x1A2B3C4D5E6F7081ULL; return 0x1A2B3C4D5E6F7081ULL; }
__declspec(noinline) uint64_t trap_b() { g_sink ^= 0x29384756ABCDEF02ULL; return 0x29384756ABCDEF02ULL; }
__declspec(noinline) uint64_t trap_c() { g_sink ^= 0x3C4D5E6F70819203ULL; return 0x3C4D5E6F70819203ULL; }
__declspec(noinline) uint64_t trap_d() { g_sink ^= 0x4E5F60718293A4B5ULL; return 0x4E5F60718293A4B5ULL; }

static uint32_t crc32_buf(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b)
            crc = (crc >> 1) ^ (0xEDB88320u & -static_cast<int32_t>(crc & 1));
    }
    return crc ^ 0xFFFFFFFFu;
}

// Fingerprint = sum of CRC32 of first 64 bytes of each trap_*.
// shortcut: 64 bytes per trap, raise if traps grow past that.
uint32_t code_fingerprint() {
    using fn_t = uint64_t(*)();
    fn_t fns[4] = { &trap_a, &trap_b, &trap_c, &trap_d };
    uint32_t sum = 0;
    for (int i = 0; i < 4; ++i) {
        auto p = reinterpret_cast<const uint8_t*>(fns[i]);
        sum += crc32_buf(p, 64);
    }
    return sum;
}

bool verify_code(uint32_t baseline) {
    return code_fingerprint() == baseline;
}

} // namespace canary
