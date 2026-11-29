// Project1/src/stub_worker.c — Phase B.2:
//   AES-GCM decrypt + watermark verify + PE map + DllMain, all inside
//   the injected target process. No CRT, no string literals, no IAT.
//
// Compiled as a freestanding x86 COFF object by the BuildStubWorkerBlob
// target in Project1.vcxproj; the .text section is then extracted by
// scripts/extract_blob.ps1 and embedded as RCDATA resource
// SB_RESOURCE_WORKER_BLOB (= 101) in the loader image.
//
// Hard constraints:
//   - NO CRT calls (memcpy/memset are intrinsified to rep movsb/stosb).
//   - NO string literals / globals => no .rdata relocations into .text.
//   - NO libraries linked => no IAT.
//   - EVERY external API reached through pointers in `sb_worker_args`.
//   - EVERY Unicode string reached through fixed-size fields in args.

#include "../include/stub_worker.h"

// Only x86 intrinsics are used. __movsb is `rep movsb` inline; cl.exe
// never emits an external _memcpy for it. We avoid the standard memcpy
// identifier entirely so there is no chance cl.exe falls back to the
// CRT symbol.
void __movsb(unsigned char*, unsigned char const*, unsigned int);
#pragma intrinsic(__movsb)

// PEB access on x86: fs:[0x30]. Intrinsic so no CRT or helper call.
unsigned long __readfsdword(unsigned long Offset);
#pragma intrinsic(__readfsdword)

// Replacement for u64 shifts — the ((uint64_t)hi << 32) idiom pulls in
// __allshl on x86. Everywhere we need to assemble a uint64_t from two
// uint32_t halves we go through this macro, which compiles to two
// plain `mov` instructions with no runtime helper call.
#define SB_U64_FROM_HI_LO(dst, hi32, lo32)         \
    do {                                           \
        uint32_t _parts[2];                        \
        _parts[0] = (uint32_t)(lo32);              \
        _parts[1] = (uint32_t)(hi32);              \
        __movsb((unsigned char*)&(dst),            \
                (unsigned char const*)_parts, 8);  \
    } while (0)

// ------------------- Blob entry trampoline -----------------------
// /Gy- merges every function into one .text; the linker preserves
// source order. scripts/extract_blob.ps1 copies .text starting at
// offset 0, so whatever function sits here becomes the thread entry.
// A forward-declared worker_entry + a non-inlined trampoline places
// the real entry at offset 0 without reordering the file.

struct sb_worker_args;
uint32_t __stdcall worker_entry(struct sb_worker_args* args);

__declspec(noinline) uint32_t __stdcall sb_entry(struct sb_worker_args* args) {
    return worker_entry(args);
}

// ------------------- Function-pointer typedefs -------------------

typedef int32_t (__stdcall *pfn_open_alg)       (uint32_t*, const uint16_t*, const uint16_t*, uint32_t);
typedef int32_t (__stdcall *pfn_set_prop)       (uint32_t,  const uint16_t*, uint8_t*, uint32_t, uint32_t);
typedef int32_t (__stdcall *pfn_gen_sym_key)    (uint32_t,  uint32_t*, uint8_t*, uint32_t, uint8_t*, uint32_t, uint32_t);
typedef int32_t (__stdcall *pfn_decrypt)        (uint32_t,  uint8_t*, uint32_t, void*, uint8_t*, uint32_t, uint8_t*, uint32_t, uint32_t*, uint32_t);
typedef int32_t (__stdcall *pfn_destroy_key)    (uint32_t);
typedef int32_t (__stdcall *pfn_close_alg)      (uint32_t,  uint32_t);
typedef int32_t (__stdcall *pfn_create_hash)    (uint32_t,  uint32_t*, uint8_t*, uint32_t, uint8_t*, uint32_t, uint32_t);
typedef int32_t (__stdcall *pfn_hash_data)      (uint32_t,  uint8_t*, uint32_t, uint32_t);
typedef int32_t (__stdcall *pfn_finish_hash)    (uint32_t,  uint8_t*, uint32_t, uint32_t);
typedef int32_t (__stdcall *pfn_destroy_hash)   (uint32_t);

typedef void*   (__stdcall *pfn_virtual_alloc)  (void*, uint32_t, uint32_t, uint32_t);
typedef int32_t (__stdcall *pfn_virtual_free)   (void*, uint32_t, uint32_t);
typedef int32_t (__stdcall *pfn_virtual_protect)(void*, uint32_t, uint32_t, uint32_t*);
typedef int32_t (__stdcall *pfn_flush_icache)   (void*, const void*, uint32_t);
typedef void*   (__stdcall *pfn_get_current_proc)(void);
typedef void*   (__stdcall *pfn_load_library_a) (const char*);
typedef void*   (__stdcall *pfn_get_proc_address)(void*, const char*);
typedef void    (__stdcall *pfn_get_system_time)(void*);

typedef int32_t (__stdcall *pfn_dll_main)       (void*, uint32_t, void*);

// ntdll for PEB loader registration.
#pragma pack(push, 4)
struct sb_unicode_string {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t Buffer;  // PVOID: 4 bytes on x86
};
struct sb_list_entry {
    uint32_t Flink;
    uint32_t Blink;
};
#pragma pack(pop)

typedef void*   (__stdcall *pfn_rtl_allocate_heap)       (void*, uint32_t, uint32_t);
typedef int32_t (__stdcall *pfn_rtl_hash_unicode_string) (const struct sb_unicode_string*, uint8_t, uint32_t, uint32_t*);
// NtCreateThreadEx — 11 args, __stdcall. CreateFlags=0x02 is
// THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH: ntdll skips the
// LdrpInitializeThread walk over PEB_LDR, so the fake entry's
// EntryPoint is never called in DLL_THREAD_ATTACH context.
typedef int32_t (__stdcall *pfn_nt_create_thread_ex)(
    uint32_t* /*ThreadHandle*/,
    uint32_t  /*DesiredAccess*/,
    void*     /*ObjectAttributes*/,
    uint32_t  /*ProcessHandle*/,
    void*     /*StartRoutine*/,
    void*     /*Argument*/,
    uint32_t  /*CreateFlags*/,
    uint32_t  /*ZeroBits*/,
    uint32_t  /*StackSize*/,
    uint32_t  /*MaxStackSize*/,
    void*     /*AttributeList*/);

// ------------------- PE32 structural mirrors ---------------------

#pragma pack(push, 2)
struct sb_dos_header {
    uint16_t e_magic;
    uint8_t  _pad[58];
    int32_t  e_lfanew;
};
#pragma pack(pop)

#pragma pack(push, 4)
struct sb_file_header {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
};

struct sb_data_directory {
    uint32_t VirtualAddress;
    uint32_t Size;
};

struct sb_opt_header32 {
    uint16_t Magic;
    uint8_t  MajorLinkerVersion;
    uint8_t  MinorLinkerVersion;
    uint32_t SizeOfCode;
    uint32_t SizeOfInitializedData;
    uint32_t SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint;
    uint32_t BaseOfCode;
    uint32_t BaseOfData;
    uint32_t ImageBase;
    uint32_t SectionAlignment;
    uint32_t FileAlignment;
    uint16_t MajorOperatingSystemVersion;
    uint16_t MinorOperatingSystemVersion;
    uint16_t MajorImageVersion;
    uint16_t MinorImageVersion;
    uint16_t MajorSubsystemVersion;
    uint16_t MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage;
    uint32_t SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem;
    uint16_t DllCharacteristics;
    uint32_t SizeOfStackReserve;
    uint32_t SizeOfStackCommit;
    uint32_t SizeOfHeapReserve;
    uint32_t SizeOfHeapCommit;
    uint32_t LoaderFlags;
    uint32_t NumberOfRvaAndSizes;
    struct sb_data_directory DataDirectory[16];
};

struct sb_nt_headers32 {
    uint32_t Signature;
    struct sb_file_header  FileHeader;
    struct sb_opt_header32 OptionalHeader;
};

struct sb_section_header {
    uint8_t  Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
};

struct sb_import_descriptor {
    uint32_t OriginalFirstThunk;
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;
    uint32_t FirstThunk;
};

struct sb_base_reloc {
    uint32_t VirtualAddress;
    uint32_t SizeOfBlock;
};

// IMAGE_TLS_DIRECTORY32 — AddressOfCallBacks is a VA (not RVA) pointing to a
// null-terminated array of VA function pointers. Both get patched by base
// relocations when the image is mapped at a non-preferred base.
struct sb_tls_dir32 {
    uint32_t StartAddressOfRawData;
    uint32_t EndAddressOfRawData;
    uint32_t AddressOfIndex;
    uint32_t AddressOfCallBacks;
    uint32_t SizeOfZeroFill;
    uint32_t Characteristics;
};
#pragma pack(pop)

// ------------------- PE constants --------------------------------
#define SB_DOS_SIG            0x5A4Du
#define SB_NT_SIG             0x00004550u
#define SB_MACH_I386          0x014Cu
#define SB_OPT_PE32           0x010Bu
#define SB_DIR_EXPORT         0
#define SB_DIR_IMPORT         1
#define SB_DIR_BASERELOC      5
#define SB_DIR_TLS            9
#define SB_SCN_EXEC           0x20000000u
#define SB_SCN_READ           0x40000000u
#define SB_SCN_WRITE          0x80000000u
#define SB_REL_ABSOLUTE       0
#define SB_REL_HIGHLOW        3
#define SB_IMPORT_BY_ORDINAL  0x80000000u

#define SB_MEM_COMMIT         0x1000u
#define SB_MEM_RESERVE        0x2000u
#define SB_MEM_RELEASE        0x8000u
#define SB_PAGE_NOACCESS      0x01u
#define SB_PAGE_READONLY      0x02u
#define SB_PAGE_READWRITE     0x04u
#define SB_PAGE_EXECUTE       0x10u
#define SB_PAGE_EXECUTE_READ  0x20u
#define SB_PAGE_EXECUTE_RW    0x40u

#define SB_DLL_PROCESS_ATTACH 1u

// PEB LDR flags we claim on the fake entry.
#define SB_LDRP_IMAGE_DLL                 0x00000004u
#define SB_LDRP_DONT_CALL_FOR_THREADS     0x00040000u
#define SB_LDRP_PROCESS_ATTACH_CALLED     0x00004000u
#define SB_LDRP_LOAD_NOTIFICATIONS_SENT   0x00080000u
#define SB_HEAP_ZERO_MEMORY               0x00000008u
#define SB_LDR_LOAD_REASON_DYNAMIC_LOAD   4u

// ------------------- Small helpers -------------------------------

static struct sb_section_header* sb_first_section(struct sb_nt_headers32* nt) {
    return (struct sb_section_header*)
        ((uint8_t*)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);
}

static int sb_ct_eq32(const uint8_t* a, const uint8_t* b) {
    uint8_t acc = 0;
    for (int i = 0; i < 32; ++i) acc |= (uint8_t)(a[i] ^ b[i]);
    return acc == 0;
}

static uint64_t sb_rd_u64_le(const uint8_t* p) {
    // Byte-wise OR with 64-bit shifts pulls in __allshl. x86 is
    // little-endian so a direct copy is equivalent and helper-free.
    uint64_t v;
    __movsb((unsigned char*)&v, (unsigned char const*)p, 8);
    return v;
}

static uint32_t sb_prot(uint32_t c) {
    int e = (c & SB_SCN_EXEC)  != 0;
    int r = (c & SB_SCN_READ)  != 0;
    int w = (c & SB_SCN_WRITE) != 0;
    if (e && w) return SB_PAGE_EXECUTE_RW;
    if (e && r) return SB_PAGE_EXECUTE_READ;
    if (e)      return SB_PAGE_EXECUTE;
    if (r && w) return SB_PAGE_READWRITE;
    if (w)      return SB_PAGE_READWRITE;
    if (r)      return SB_PAGE_READONLY;
    return SB_PAGE_NOACCESS;
}

// Number of bytes (including trailing L"\0") in a fixed wide buffer.
static uint32_t sb_wcslen_bytes(const uint16_t* s) {
    uint32_t cb = 0;
    while (s[cb / 2] != 0) cb += 2;
    return cb + 2;
}

// ------------------- HMAC-SHA256 via BCrypt ----------------------
static int sb_hmac_sha256(
    struct sb_worker_args* a,
    const uint8_t* key, uint32_t key_len,
    const uint8_t* data, uint32_t data_len,
    uint8_t out[32])
{
    pfn_open_alg     open_alg     = (pfn_open_alg)    a->p_open_alg;
    pfn_create_hash  create_hash  = (pfn_create_hash) a->p_create_hash;
    pfn_hash_data    hash_data    = (pfn_hash_data)   a->p_hash_data;
    pfn_finish_hash  finish_hash  = (pfn_finish_hash) a->p_finish_hash;
    pfn_destroy_hash destroy_hash = (pfn_destroy_hash)a->p_destroy_hash;
    pfn_close_alg    close_alg    = (pfn_close_alg)   a->p_close_alg;

    uint32_t h_alg = 0, h_hash = 0;
    int ok = 0;
    if (open_alg(&h_alg, a->s_sha256, (const uint16_t*)0, SB_BCRYPT_ALG_HANDLE_HMAC_FLAG) < 0)
        return 0;
    if (create_hash(h_alg, &h_hash, (uint8_t*)0, 0, (uint8_t*)key, key_len, 0) >= 0) {
        if (hash_data(h_hash, (uint8_t*)data, data_len, 0) >= 0) {
            if (finish_hash(h_hash, out, 32, 0) >= 0) ok = 1;
        }
    }
    if (h_hash) destroy_hash(h_hash);
    close_alg(h_alg, 0);
    return ok;
}

// ------------------- Watermark verify ----------------------------
// wm[0..32]   = hwid_hash
// wm[32..64]  = license_hash
// wm[64..72]  = issued_at (u64 LE)
// wm[72..80]  = ttl (u64 LE)
// wm[80..96]  = nonce (opaque)
// wm[96..128] = HMAC-SHA256(k_watermark, wm[0..96])
static uint32_t sb_verify_watermark(struct sb_worker_args* a) {
    const uint8_t* wm = (const uint8_t*)(uintptr_t)a->pt_ptr;

    if (!sb_ct_eq32(a->hwid_bytes,    wm + 0))   return SB_RC_WM_HWID_MISMATCH;
    if (!sb_ct_eq32(a->license_hash,  wm + 32))  return SB_RC_WM_LICENSE_MISMATCH;

    uint64_t issued_at = sb_rd_u64_le(wm + 64);
    uint64_t ttl       = sb_rd_u64_le(wm + 72);

    pfn_get_system_time get_time = (pfn_get_system_time)a->p_get_system_time;
    struct sb_filetime ft;
    get_time(&ft);

    // Load FILETIME as a single uint64_t without the ((hi << 32) | lo)
    // idiom, which emits __allshl on x86.
    uint64_t ft100;
    SB_U64_FROM_HI_LO(ft100, ft.dwHighDateTime, ft.dwLowDateTime);

    uint64_t deadline_unix = issued_at + ttl;
    if (deadline_unix < issued_at) return SB_RC_WM_EXPIRED; // u64 overflow

    // Compute deadline_100ns = SB_UNIX_EPOCH_100NS + deadline_unix * 1e7
    // without invoking __allmul or __aulldiv. We expand u64 * u32 as two
    // 32x32->64 multiplies (which cl emits as inline MUL edx:eax) and
    // reassemble by dword — never using a u64 shift.
    uint32_t a_lo = (uint32_t)deadline_unix;
    uint32_t a_hi = (uint32_t)(deadline_unix >> 32); // emits `mov reg, [dl+4]`
    uint64_t lo64 = (uint64_t)a_lo * 10000000u;
    uint64_t hi64 = (uint64_t)a_hi * 10000000u;
    uint32_t lo_lo = (uint32_t)lo64;
    uint32_t lo_hi = (uint32_t)(lo64 >> 32);
    uint32_t hi_lo = (uint32_t)hi64;
    uint32_t sum_hi = lo_hi + hi_lo;
    uint64_t deadline_100ns;
    SB_U64_FROM_HI_LO(deadline_100ns, sum_hi, lo_lo);
    deadline_100ns += SB_UNIX_EPOCH_100NS;

    if (ft100 > deadline_100ns) return SB_RC_WM_EXPIRED;

    uint8_t sig[32];
    if (!sb_hmac_sha256(a, a->k_watermark, 32, wm, 96, sig))
        return SB_RC_WM_SIG_FAIL;
    if (!sb_ct_eq32(sig, wm + 96))
        return SB_RC_WM_SIG_FAIL;

    return SB_RC_OK;
}

// ------------------- PEB loader registration ---------------------
// CRT init (_DllMainCRTStartup -> _initterm, FLS/TLS bootstrap) walks
// the PEB loader lists looking for the current module. A manual mapper
// that skips that registration traps the DllMain thread in ntdll. We
// splice a plausible LDR_DATA_TABLE_ENTRY at the tail of the three
// module lists so the walker finds us. x86 Win10 1809+ layout:
//   0x00 InLoadOrderLinks   (LIST_ENTRY)
//   0x08 InMemoryOrderLinks (LIST_ENTRY)
//   0x10 InInitializationOrderLinks (LIST_ENTRY)
//   0x18 DllBase, 0x1C EntryPoint, 0x20 SizeOfImage
//   0x24 FullDllName (UNICODE_STRING)
//   0x2C BaseDllName (UNICODE_STRING)
//   0x34 Flags, 0x38 ObsoleteLoadCount, 0x3A TlsIndex
//   0x94 BaseNameHashValue, 0x98 LoadReason
// Name buffers must outlive args_remote (which the loader wipes once the
// worker returns), so we park them in the same heap block as the entry.
static uint32_t sb_register_in_loader(struct sb_worker_args* a,
                                      uint32_t base,
                                      uint32_t size_of_image,
                                      uint32_t entry_point)
{
    uint32_t peb = (uint32_t)__readfsdword(0x30);
    if (!peb) return SB_RC_PEB_FAIL;

    uint32_t process_heap = *(uint32_t*)(uintptr_t)(peb + 0x18);
    uint32_t ldr          = *(uint32_t*)(uintptr_t)(peb + 0x0C);
    if (!process_heap || !ldr) return SB_RC_PEB_FAIL;

    pfn_rtl_allocate_heap       halloc = (pfn_rtl_allocate_heap)      (uintptr_t)a->p_rtl_allocate_heap;
    pfn_rtl_hash_unicode_string hashus = (pfn_rtl_hash_unicode_string)(uintptr_t)a->p_rtl_hash_unicode_string;
    if (!halloc || !hashus) return SB_RC_PEB_FAIL;

    // 0x120 for the entry (slack above the x86 size), 0x100 for the full
    // path wide buffer, 0x40 for the base name wide buffer.
    const uint32_t ENTRY_SZ = 0x120;
    const uint32_t FULL_OFF = ENTRY_SZ;
    const uint32_t FULL_CAP = 0x100;
    const uint32_t BASE_OFF = FULL_OFF + FULL_CAP;
    const uint32_t BASE_CAP = 0x40;
    const uint32_t BLOCK_SZ = ENTRY_SZ + FULL_CAP + BASE_CAP;

    uint8_t* entry = (uint8_t*)halloc(
        (void*)(uintptr_t)process_heap, SB_HEAP_ZERO_MEMORY, BLOCK_SZ);
    if (!entry) return SB_RC_PEB_FAIL;

    // Copy wide names out of args into the heap block, measure lengths.
    uint32_t full_len = 0;
    while (a->s_full_dll_name[full_len / 2] != 0 && full_len + 2 < FULL_CAP) full_len += 2;
    uint32_t base_len = 0;
    while (a->s_base_dll_name[base_len / 2] != 0 && base_len + 2 < BASE_CAP) base_len += 2;
    __movsb((unsigned char*)(entry + FULL_OFF),
            (unsigned char const*)a->s_full_dll_name, full_len + 2);
    __movsb((unsigned char*)(entry + BASE_OFF),
            (unsigned char const*)a->s_base_dll_name, base_len + 2);

    // Fixed fields. EntryPoint=0: LdrpInitializeThread walks PEB_LDR for
    // every new thread the target creates and, for each entry, activates
    // EntryPointActivationContext (ntdll+~0x39140 on Win10 x86) and calls
    // EntryPoint with DLL_THREAD_ATTACH. Our fake entry has no real
    // activation context, so any thread the target spawns after mapping
    // AVs inside ntdll. Zeroing EntryPoint makes the loader skip this
    // entry entirely on thread init. DllMain is still invoked once by
    // the worker itself (see sb_map_pe → direct call).
    *(uint32_t*)(entry + 0x18) = base;
    *(uint32_t*)(entry + 0x1C) = 0;
    *(uint32_t*)(entry + 0x20) = size_of_image;
    (void)entry_point;

    // FullDllName (UNICODE_STRING at 0x24).
    *(uint16_t*)(entry + 0x24) = (uint16_t)full_len;
    *(uint16_t*)(entry + 0x26) = (uint16_t)(full_len + 2);
    *(uint32_t*)(entry + 0x28) = (uint32_t)(uintptr_t)(entry + FULL_OFF);

    // BaseDllName (UNICODE_STRING at 0x2C).
    *(uint16_t*)(entry + 0x2C) = (uint16_t)base_len;
    *(uint16_t*)(entry + 0x2E) = (uint16_t)(base_len + 2);
    *(uint32_t*)(entry + 0x30) = (uint32_t)(uintptr_t)(entry + BASE_OFF);

    *(uint32_t*)(entry + 0x34) =
        SB_LDRP_IMAGE_DLL | SB_LDRP_PROCESS_ATTACH_CALLED |
        SB_LDRP_LOAD_NOTIFICATIONS_SENT | SB_LDRP_DONT_CALL_FOR_THREADS;
    *(uint16_t*)(entry + 0x38) = 0xFFFFu;  // ObsoleteLoadCount — pinned.
    *(uint16_t*)(entry + 0x3A) = 0;        // TlsIndex.

    // BaseNameHashValue — ask ntdll for the exact algorithm the loader
    // uses so the hash-table fast path finds us. On failure, leave zero
    // and rely on the list walk.
    {
        struct sb_unicode_string us;
        us.Length        = (uint16_t)base_len;
        us.MaximumLength = (uint16_t)(base_len + 2);
        us.Buffer        = (uint32_t)(uintptr_t)(entry + BASE_OFF);
        uint32_t h = 0;
        if (hashus(&us, 1 /* case-insensitive */, 0 /* HASH_STRING_ALGORITHM_DEFAULT */, &h) >= 0) {
            *(uint32_t*)(entry + 0x94) = h;
        }
    }
    *(uint32_t*)(entry + 0x98) = SB_LDR_LOAD_REASON_DYNAMIC_LOAD;

    // --- Splice at tail of the three module lists --------------------
    // Head addresses inside PEB_LDR_DATA, and our entry's link offsets.
    uint32_t head_vas[3];
    head_vas[0] = ldr + 0x0C; // InLoadOrderModuleList
    head_vas[1] = ldr + 0x14; // InMemoryOrderModuleList
    head_vas[2] = ldr + 0x1C; // InInitializationOrderModuleList
    uint32_t link_offs[3] = { 0x00, 0x08, 0x10 };

    for (int i = 0; i < 3; ++i) {
        struct sb_list_entry* head = (struct sb_list_entry*)(uintptr_t)head_vas[i];
        uint32_t new_va = (uint32_t)(uintptr_t)entry + link_offs[i];
        struct sb_list_entry* new_le = (struct sb_list_entry*)(uintptr_t)new_va;
        uint32_t old_tail_va = head->Blink;
        if (!old_tail_va) {
            // Empty list head on an initialized PEB shouldn't happen; bail.
            return SB_RC_PEB_FAIL;
        }
        struct sb_list_entry* old_tail = (struct sb_list_entry*)(uintptr_t)old_tail_va;
        new_le->Flink  = (uint32_t)(uintptr_t)head;
        new_le->Blink  = old_tail_va;
        old_tail->Flink = new_va;
        head->Blink     = new_va;
    }

    return SB_RC_OK;
}

// ------------------- PE map (i386) -------------------------------
static uint32_t sb_map_pe(struct sb_worker_args* a,
                          const uint8_t* pe_bytes, uint32_t pe_size)
{
    if (pe_size < sizeof(struct sb_dos_header)) return SB_RC_PE_BAD_DOS;
    const struct sb_dos_header* dos = (const struct sb_dos_header*)pe_bytes;
    if (dos->e_magic != SB_DOS_SIG)   return SB_RC_PE_BAD_DOS;
    if (dos->e_lfanew < 0)            return SB_RC_PE_BAD_NT;
    if ((uint32_t)dos->e_lfanew + sizeof(struct sb_nt_headers32) > pe_size) return SB_RC_PE_BAD_NT;

    const struct sb_nt_headers32* nt_src =
        (const struct sb_nt_headers32*)(pe_bytes + dos->e_lfanew);
    if (nt_src->Signature != SB_NT_SIG)               return SB_RC_PE_BAD_NT;
    if (nt_src->FileHeader.Machine != SB_MACH_I386)   return SB_RC_PE_BAD_MACHINE;
    if (nt_src->OptionalHeader.Magic != SB_OPT_PE32)  return SB_RC_PE_BAD_NT;
    if (nt_src->FileHeader.SizeOfOptionalHeader < sizeof(struct sb_opt_header32)) return SB_RC_PE_BAD_NT;
    if (nt_src->OptionalHeader.SectionAlignment < 0x1000) return SB_RC_PE_BAD_NT;

    uint16_t n_sec = nt_src->FileHeader.NumberOfSections;
    if (n_sec == 0 || n_sec > 96) return SB_RC_PE_BAD_NT;

    uint32_t image_size = nt_src->OptionalHeader.SizeOfImage;
    if (image_size == 0 || image_size > 0x10000000u) return SB_RC_PE_ALLOC_FAIL;

    pfn_virtual_alloc    valloc   = (pfn_virtual_alloc)   a->p_virtual_alloc;
    pfn_virtual_free     vfree    = (pfn_virtual_free)    a->p_virtual_free;
    pfn_virtual_protect  vprot    = (pfn_virtual_protect) a->p_virtual_protect;
    pfn_flush_icache     ficache  = (pfn_flush_icache)    a->p_flush_icache;
    pfn_get_current_proc gcurproc = (pfn_get_current_proc)a->p_get_current_proc;
    pfn_load_library_a   lla      = (pfn_load_library_a)  a->p_load_library_a;
    pfn_get_proc_address gpa      = (pfn_get_proc_address)a->p_get_proc_address;

    uint8_t* base = (uint8_t*)valloc(
        (void*)0, image_size, SB_MEM_COMMIT | SB_MEM_RESERVE, SB_PAGE_READWRITE);
    if (!base) return SB_RC_PE_ALLOC_FAIL;

    uint32_t sz_hdrs = nt_src->OptionalHeader.SizeOfHeaders;
    if (sz_hdrs > pe_size || sz_hdrs > image_size) {
        vfree(base, 0, SB_MEM_RELEASE);
        return SB_RC_PE_BAD_NT;
    }
    __movsb((unsigned char*)base, (unsigned char const*)pe_bytes, sz_hdrs);

    struct sb_nt_headers32*  nt_dst = (struct sb_nt_headers32*)(base + dos->e_lfanew);
    struct sb_section_header* sec   = sb_first_section(nt_dst);

    // --- Copy sections ---
    for (uint16_t i = 0; i < n_sec; ++i) {
        if (sec[i].SizeOfRawData == 0) continue;
        if (sec[i].VirtualAddress > image_size ||
            sec[i].SizeOfRawData > image_size ||
            (uint64_t)sec[i].VirtualAddress + sec[i].SizeOfRawData > image_size ||
            (uint64_t)sec[i].PointerToRawData + sec[i].SizeOfRawData > pe_size)
        {
            vfree(base, 0, SB_MEM_RELEASE);
            return SB_RC_PE_SEC_COPY_FAIL;
        }
        __movsb((unsigned char*)(base + sec[i].VirtualAddress),
                (unsigned char const*)(pe_bytes + sec[i].PointerToRawData),
                sec[i].SizeOfRawData);
    }

    // --- Apply base relocations ---
    {
        struct sb_data_directory* rdir =
            &nt_dst->OptionalHeader.DataDirectory[SB_DIR_BASERELOC];
        if (rdir->Size && rdir->VirtualAddress) {
            if (rdir->VirtualAddress > image_size ||
                (uint64_t)rdir->VirtualAddress + rdir->Size > image_size)
            {
                vfree(base, 0, SB_MEM_RELEASE);
                return SB_RC_PE_RELOC_FAIL;
            }
            uint32_t delta = (uint32_t)(uintptr_t)base - nt_src->OptionalHeader.ImageBase;
            if (delta != 0) {
                struct sb_base_reloc* block =
                    (struct sb_base_reloc*)(base + rdir->VirtualAddress);
                uint8_t* r_end = (uint8_t*)block + rdir->Size;
                while ((uint8_t*)block < r_end && block->SizeOfBlock != 0) {
                    if (block->SizeOfBlock < sizeof(struct sb_base_reloc) ||
                        (uint8_t*)block + block->SizeOfBlock > r_end)
                    {
                        vfree(base, 0, SB_MEM_RELEASE);
                        return SB_RC_PE_RELOC_FAIL;
                    }
                    uint32_t count  = (block->SizeOfBlock - sizeof(struct sb_base_reloc)) / sizeof(uint16_t);
                    uint16_t* entries = (uint16_t*)(block + 1);
                    for (uint32_t j = 0; j < count; ++j) {
                        uint16_t type = entries[j] >> 12;
                        uint16_t offs = entries[j] & 0x0FFFu;
                        if (type == SB_REL_ABSOLUTE) continue;
                        if (type == SB_REL_HIGHLOW) {
                            if ((uint64_t)block->VirtualAddress + offs + 4 > image_size) {
                                vfree(base, 0, SB_MEM_RELEASE);
                                return SB_RC_PE_RELOC_FAIL;
                            }
                            uint32_t* target =
                                (uint32_t*)(base + block->VirtualAddress + offs);
                            *target += delta;
                            continue;
                        }
                        vfree(base, 0, SB_MEM_RELEASE);
                        return SB_RC_PE_RELOC_FAIL;
                    }
                    block = (struct sb_base_reloc*)((uint8_t*)block + block->SizeOfBlock);
                }
            }
        }
    }

    // --- Resolve imports ---
    {
        struct sb_data_directory* idir =
            &nt_dst->OptionalHeader.DataDirectory[SB_DIR_IMPORT];
        if (idir->Size && idir->VirtualAddress) {
            if (idir->VirtualAddress > image_size ||
                (uint64_t)idir->VirtualAddress + idir->Size > image_size)
            {
                vfree(base, 0, SB_MEM_RELEASE);
                return SB_RC_PE_IMPORT_FAIL;
            }
            struct sb_import_descriptor* desc =
                (struct sb_import_descriptor*)(base + idir->VirtualAddress);
            uint8_t* image_end = base + image_size;
            while ((uint8_t*)desc + sizeof(struct sb_import_descriptor) <= image_end
                   && desc->Name != 0)
            {
                if (desc->Name >= image_size) {
                    vfree(base, 0, SB_MEM_RELEASE);
                    return SB_RC_PE_IMPORT_FAIL;
                }
                char* mod_name = (char*)(base + desc->Name);
                void* mod = lla(mod_name);
                if (!mod) {
                    vfree(base, 0, SB_MEM_RELEASE);
                    return SB_RC_PE_IMPORT_FAIL;
                }
                uint32_t thunk_rva = desc->OriginalFirstThunk
                                     ? desc->OriginalFirstThunk
                                     : desc->FirstThunk;
                uint32_t iat_rva   = desc->FirstThunk;
                if (!thunk_rva || !iat_rva ||
                    thunk_rva >= image_size || iat_rva >= image_size)
                {
                    vfree(base, 0, SB_MEM_RELEASE);
                    return SB_RC_PE_IMPORT_FAIL;
                }
                uint32_t* orig = (uint32_t*)(base + thunk_rva);
                uint32_t* iat  = (uint32_t*)(base + iat_rva);
                while ((uint8_t*)orig + 4 <= image_end &&
                       (uint8_t*)iat  + 4 <= image_end &&
                       *orig != 0)
                {
                    void* fn = (void*)0;
                    if (*orig & SB_IMPORT_BY_ORDINAL) {
                        // GetProcAddress(mod, MAKEINTRESOURCEA(ord)) — Windows
                        // encodes "lookup by ordinal" as a pointer whose high
                        // bits are zero and the low 16 are the ordinal.
                        uint32_t ord = *orig & 0xFFFFu;
                        fn = gpa(mod, (const char*)(uintptr_t)ord);
                    } else {
                        uint32_t name_rva = *orig;
                        if (name_rva + 3 >= image_size) {
                            vfree(base, 0, SB_MEM_RELEASE);
                            return SB_RC_PE_IMPORT_FAIL;
                        }
                        // IMAGE_IMPORT_BY_NAME = WORD Hint; char Name[].
                        char* fn_name = (char*)(base + name_rva + 2);
                        fn = gpa(mod, fn_name);
                    }
                    if (!fn) {
                        vfree(base, 0, SB_MEM_RELEASE);
                        return SB_RC_PE_IMPORT_FAIL;
                    }
                    *iat = (uint32_t)(uintptr_t)fn;
                    orig++; iat++;
                }
                desc++;
            }
        }
    }

    // --- Per-section protection ---
    for (uint16_t i = 0; i < n_sec; ++i) {
        if (sec[i].VirtualSize == 0) continue;
        if (sec[i].VirtualAddress > image_size ||
            sec[i].VirtualSize > image_size ||
            (uint64_t)sec[i].VirtualAddress + sec[i].VirtualSize > image_size)
        {
            vfree(base, 0, SB_MEM_RELEASE);
            return SB_RC_PE_PROTECT_FAIL;
        }
        uint32_t old = 0;
        if (!vprot(base + sec[i].VirtualAddress,
                   sec[i].VirtualSize,
                   sb_prot(sec[i].Characteristics), &old))
        {
            vfree(base, 0, SB_MEM_RELEASE);
            return SB_RC_PE_PROTECT_FAIL;
        }
    }

    // --- PEB loader registration (DISABLED) ---
    // We used to splice a fake LDR_DATA_TABLE_ENTRY onto the three PEB
    // loader lists so the CRT bootstrap could walk the lists and find
    // us. That walk happens once, at DllMain time, and we call DllMain
    // ourselves anyway (see the DllMain call below). The side effect
    // was fatal: every thread the TARGET creates after we map goes
    // through LdrpInitializeThread, which iterates PEB_LDR and, for
    // each entry, dereferences EntryPointActivationContext (off 0x48)
    // and DdagNode (off 0x50) before checking EntryPoint or any flag.
    // Our fake entry has no valid ACTIVATION_CONTEXT and no DdagNode;
    // the game spawns threads during level load and crashes at
    // ntdll+~0x39140 (RtlpInitializeThunkContext, just before
    // RtlActivateActivationContextUnsafeFast).
    // Entry-point RVA is still validated (it's used again below for
    // the dll_main call), but we no longer splice into the loader.
    //   Side effects:
    //   - GetModuleHandleEx(FROM_ADDRESS) for this DLL fails. main.cpp
    //     already falls back to a plain thread exit in that path.
    //   - SEH dispatcher validates handlers via LdrpInvertedFunctionTable.
    //     The DLL is linked with /SAFESEH:NO so the dispatcher skips the
    //     inverted-table check for its handlers and __try/__except works.
    if (nt_src->OptionalHeader.AddressOfEntryPoint >= image_size) {
        vfree(base, 0, SB_MEM_RELEASE);
        return SB_RC_PE_BAD_NT;
    }
    (void)&sb_register_in_loader;

    // --- TLS callbacks ---
    // Normal loader fires these between IAT fixup and DllMain. AddressOfCallBacks
    // is a VA (not RVA) that base relocs patched above; dereference it as a
    // null-terminated array of callback VAs. Each callback is called with the
    // same signature as DllMain; ignore the void return.
    {
        struct sb_data_directory* tdir =
            &nt_dst->OptionalHeader.DataDirectory[SB_DIR_TLS];
        if (tdir->Size && tdir->VirtualAddress) {
            if (tdir->VirtualAddress > image_size ||
                (uint64_t)tdir->VirtualAddress + sizeof(struct sb_tls_dir32) > image_size)
            {
                vfree(base, 0, SB_MEM_RELEASE);
                return SB_RC_PE_TLS_FAIL;
            }
            struct sb_tls_dir32* tls =
                (struct sb_tls_dir32*)(base + tdir->VirtualAddress);
            if (tls->AddressOfCallBacks) {
                uint32_t cb_va = tls->AddressOfCallBacks;
                uint32_t base_va = (uint32_t)(uintptr_t)base;
                uint32_t image_end_va = base_va + image_size;
                if (cb_va < base_va || cb_va >= image_end_va) {
                    vfree(base, 0, SB_MEM_RELEASE);
                    return SB_RC_PE_TLS_FAIL;
                }
                uint32_t* cbs = (uint32_t*)(uintptr_t)cb_va;
                // Defensive cap: a corrupted array must not loop forever.
                for (uint32_t k = 0; k < 64; ++k) {
                    if ((uint32_t)(uintptr_t)(cbs + 1) > image_end_va) {
                        vfree(base, 0, SB_MEM_RELEASE);
                        return SB_RC_PE_TLS_FAIL;
                    }
                    uint32_t cb = *cbs;
                    if (cb == 0) break;
                    if (cb < base_va || cb >= image_end_va) {
                        vfree(base, 0, SB_MEM_RELEASE);
                        return SB_RC_PE_TLS_FAIL;
                    }
                    pfn_dll_main tls_cb = (pfn_dll_main)(uintptr_t)cb;
                    tls_cb((void*)(uintptr_t)base, SB_DLL_PROCESS_ATTACH, (void*)0);
                    cbs++;
                }
            }
        }
    }

    // --- Anti-dump wipe of headers, then read-only ---
    // DIAG: wipe removido temporariamente. Causa suspeita de AV pos-DllMain
    // quando o DLL le o proprio header. Headers ficam read-only mas intactos.
    {
        uint32_t old = 0;
        if (!vprot(base, sz_hdrs, SB_PAGE_READONLY, &old)) {
            vfree(base, 0, SB_MEM_RELEASE);
            return SB_RC_PE_PROTECT_FAIL;
        }
    }

    ficache(gcurproc(), base, image_size);

    if (nt_src->OptionalHeader.AddressOfEntryPoint >= image_size) {
        vfree(base, 0, SB_MEM_RELEASE);
        return SB_RC_PE_BAD_NT;
    }

    a->mapped_base = (uint32_t)(uintptr_t)base;
    a->mapped_size = image_size;
    a->entry_point = (uint32_t)(uintptr_t)
        (base + nt_src->OptionalHeader.AddressOfEntryPoint);
    return SB_RC_OK;
}

// ------------------- Entry point ---------------------------------
// __stdcall: the caller (stub.asm) pushes `args`, the worker clears via
// `ret 4`. x86 linker decorates to `_worker_entry@4`; the extracted
// blob starts with this function's prologue because /Gy- forces every
// static-inlined local into the same `.text$mn` as the entry point.
uint32_t __stdcall worker_entry(struct sb_worker_args* args) {
    if (!args)                                              return SB_RC_ARGS_NULL;
    if (args->stop_flag)                                    return SB_RC_STOP_FLAG;
    if (!args->p_load_library_a || !args->p_get_proc_address) return SB_RC_MISSING_PFN;
    if (!args->p_open_alg || !args->p_set_prop ||
        !args->p_gen_sym_key || !args->p_decrypt ||
        !args->p_destroy_key || !args->p_close_alg)         return SB_RC_MISSING_PFN;
    if (!args->p_create_hash || !args->p_hash_data ||
        !args->p_finish_hash || !args->p_destroy_hash)      return SB_RC_MISSING_PFN;
    if (!args->p_virtual_alloc || !args->p_virtual_free ||
        !args->p_virtual_protect || !args->p_flush_icache ||
        !args->p_get_current_proc || !args->p_get_system_time) return SB_RC_MISSING_PFN;
    if (!args->p_rtl_allocate_heap || !args->p_rtl_hash_unicode_string) return SB_RC_MISSING_PFN;
    if (args->pt_cap < args->ct_len)                        return SB_RC_PT_CAP_TOO_SMALL;

    // ---------- Force bcrypt.dll into the target process ----------
    // Under same-boot ASLR the resulting base matches the loader's,
    // so the pre-resolved BCrypt* pointers in args are valid for the
    // target. If the target already has bcrypt loaded this is a cheap
    // refcount bump.
    {
        pfn_load_library_a lla = (pfn_load_library_a)args->p_load_library_a;
        if (!lla(args->s_bcrypt_dll)) {
            args->result_code = SB_RC_BCRYPT_LOAD_FAIL;
            return SB_RC_BCRYPT_LOAD_FAIL;
        }
    }

    // ---------- AES-GCM decrypt ----------
    pfn_open_alg    open_alg    = (pfn_open_alg)   args->p_open_alg;
    pfn_set_prop    set_prop    = (pfn_set_prop)   args->p_set_prop;
    pfn_gen_sym_key gen_sym_key = (pfn_gen_sym_key)args->p_gen_sym_key;
    pfn_decrypt     decrypt     = (pfn_decrypt)    args->p_decrypt;
    pfn_destroy_key destroy_key = (pfn_destroy_key)args->p_destroy_key;
    pfn_close_alg   close_alg   = (pfn_close_alg)  args->p_close_alg;

    uint32_t h_alg_aes = 0, h_key = 0;
    int32_t st = open_alg(&h_alg_aes, args->s_aes, (const uint16_t*)0, 0);
    if (st < 0) { args->result_code = SB_RC_OPEN_ALG_FAILED; return SB_RC_OPEN_ALG_FAILED; }

    {
        uint32_t cb = sb_wcslen_bytes(args->s_chaining_mode_gcm);
        st = set_prop(h_alg_aes, args->s_chaining_mode,
                      (uint8_t*)args->s_chaining_mode_gcm, cb, 0);
        if (st < 0) {
            close_alg(h_alg_aes, 0);
            args->result_code = SB_RC_SET_CHAIN_FAILED;
            return SB_RC_SET_CHAIN_FAILED;
        }
    }

    st = gen_sym_key(h_alg_aes, &h_key, (uint8_t*)0, 0,
                     args->k_payload_aes, 32, 0);
    if (st < 0) {
        close_alg(h_alg_aes, 0);
        args->result_code = SB_RC_GEN_KEY_FAILED;
        return SB_RC_GEN_KEY_FAILED;
    }

    struct sb_bcrypt_auth_info info;
    info.cbSize        = sizeof(info);
    info.dwInfoVersion = SB_BCRYPT_AUTH_MODE_INFO_VERSION;
    info.pbNonce       = (uint32_t)(uintptr_t)args->iv;
    info.cbNonce       = 12;
    info.pbAuthData    = 0;
    info.cbAuthData    = 0;
    info.pbTag         = (uint32_t)(uintptr_t)args->tag;
    info.cbTag         = 16;
    info.pbMacContext  = 0;
    info.cbMacContext  = 0;
    info.cbAAD         = 0;
    info.cbData        = 0;
    info.dwFlags       = 0;

    uint32_t pt_written = 0;
    st = decrypt(h_key,
                 (uint8_t*)(uintptr_t)args->ct_ptr, args->ct_len,
                 &info,
                 (uint8_t*)0, 0,
                 (uint8_t*)(uintptr_t)args->pt_ptr, args->pt_cap,
                 &pt_written, 0);
    destroy_key(h_key);
    close_alg(h_alg_aes, 0);
    if (st < 0) {
        args->result_code = SB_RC_DECRYPT_FAILED;
        return SB_RC_DECRYPT_FAILED;
    }
    args->pt_len_out = pt_written;

    // ---------- Watermark verify ----------
    if (pt_written < 128) {
        args->result_code = SB_RC_WM_SHORT;
        return SB_RC_WM_SHORT;
    }
    uint32_t rc = sb_verify_watermark(args);
    if (rc != SB_RC_OK) { args->result_code = rc; return rc; }

    // ---------- PE map ----------
    const uint8_t* pe_bytes = (const uint8_t*)(uintptr_t)args->pt_ptr + 128;
    uint32_t       pe_size  = pt_written - 128;
    rc = sb_map_pe(args, pe_bytes, pe_size);
    if (rc != SB_RC_OK) { args->result_code = rc; return rc; }

    // ---------- Call DllMain(DLL_PROCESS_ATTACH) ----------
    pfn_dll_main dll_main = (pfn_dll_main)(uintptr_t)args->entry_point;
    int32_t dr = dll_main((void*)(uintptr_t)args->mapped_base,
                          SB_DLL_PROCESS_ATTACH, (void*)0);
    args->dll_main_rc = (uint32_t)dr;
    if (dr == 0) {
        args->result_code = SB_RC_DLLMAIN_FAIL;
        return SB_RC_DLLMAIN_FAIL;
    }

    // ---------- Spawn DLL's StartMain via NtCreateThreadEx ----------
    // The DLL exposes DWORD WINAPI StartMain(LPVOID) and leaves its
    // DllMain thread-less. Resolve that export from the mapped image's
    // export directory and start it with THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH
    // (0x02) so ntdll skips LdrpInitializeThread — avoiding entry-point
    // calls into the fake PEB_LDR entries left by manual mapping.
    {
        uint32_t base = args->mapped_base;
        struct sb_dos_header*     dos = (struct sb_dos_header*)(uintptr_t)base;
        struct sb_nt_headers32*   nt  = (struct sb_nt_headers32*)(uintptr_t)(base + dos->e_lfanew);
        struct sb_data_directory* dd  = &nt->OptionalHeader.DataDirectory[SB_DIR_EXPORT];
        if (dd->VirtualAddress == 0 || dd->Size == 0) {
            args->result_code = SB_RC_START_MAIN_MISSING;
            return SB_RC_START_MAIN_MISSING;
        }
        uint8_t*  ed    = (uint8_t*)(uintptr_t)(base + dd->VirtualAddress);
        uint32_t  n_nm  = *(uint32_t*)(ed + 0x18);
        uint32_t  rva_f = *(uint32_t*)(ed + 0x1C);
        uint32_t  rva_n = *(uint32_t*)(ed + 0x20);
        uint32_t  rva_o = *(uint32_t*)(ed + 0x24);
        uint32_t* funcs = (uint32_t*)(uintptr_t)(base + rva_f);
        uint32_t* names = (uint32_t*)(uintptr_t)(base + rva_n);
        uint16_t* ords  = (uint16_t*)(uintptr_t)(base + rva_o);

        // "StartMain" matched inline (no rodata literal: extract_blob.ps1
        // rejects any reloc targeting a symbol outside .text).
        uint32_t start_va = 0;
        for (uint32_t i = 0; i < n_nm; ++i) {
            const char* nm = (const char*)(uintptr_t)(base + names[i]);
            if (nm[0] == 'S' && nm[1] == 't' && nm[2] == 'a' && nm[3] == 'r'
             && nm[4] == 't' && nm[5] == 'M' && nm[6] == 'a' && nm[7] == 'i'
             && nm[8] == 'n' && nm[9] == 0) {
                uint16_t ord = ords[i];
                start_va = base + funcs[ord];
                break;
            }
        }
        if (start_va == 0) {
            args->result_code = SB_RC_START_MAIN_MISSING;
            return SB_RC_START_MAIN_MISSING;
        }

        pfn_nt_create_thread_ex ncte =
            (pfn_nt_create_thread_ex)(uintptr_t)args->p_nt_create_thread_ex;
        if (!ncte) {
            args->result_code = SB_RC_MISSING_PFN;
            return SB_RC_MISSING_PFN;
        }
        uint32_t h_start = 0;
        int32_t  st = ncte(
            &h_start,
            0x1FFFFFu,          // THREAD_ALL_ACCESS
            (void*)0,           // ObjectAttributes
            0xFFFFFFFFu,        // ProcessHandle (current process pseudo)
            (void*)(uintptr_t)start_va,
            (void*)0,           // Argument
            0x00000002u,        // THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH
            0, 0, 0, (void*)0);
        if (st < 0) {
            args->result_code = SB_RC_START_MAIN_THREAD;
            return SB_RC_START_MAIN_THREAD;
        }
        // Handle leaks on purpose: closing it would need NtClose, and the
        // thread owns itself until StartMain returns (FreeLibraryAndExitThread).
        (void)h_start;
    }

    // --- Anti-dump: wipe MZ + PE signature (6 bytes) ---
    // A generic dumper scans the target's committed regions for "MZ" at
    // page start. Once StartMain is running it never reads its own
    // IMAGE_DOS_HEADER / IMAGE_NT_HEADERS, so clobbering both signatures
    // removes the two 4-byte landmarks dumpers key off without touching
    // any section data. The previous full-header wipe caused post-DllMain
    // AVs because something still dereferenced header fields; wiping only
    // the signatures keeps DOS/NT structs addressable.
    {
        uint32_t base = args->mapped_base;
        struct sb_dos_header*   dos = (struct sb_dos_header*)(uintptr_t)base;
        int32_t  e_lfa = dos->e_lfanew;
        uint8_t* nt_sig = (uint8_t*)(uintptr_t)(base + (uint32_t)e_lfa);
        pfn_virtual_protect vprot_w = (pfn_virtual_protect)args->p_virtual_protect;
        uint32_t old = 0;
        if (vprot_w((void*)(uintptr_t)base, 0x1000, SB_PAGE_READWRITE, &old)) {
            ((uint8_t*)(uintptr_t)base)[0] = 0;
            ((uint8_t*)(uintptr_t)base)[1] = 0;
            nt_sig[0] = 0; nt_sig[1] = 0; nt_sig[2] = 0; nt_sig[3] = 0;
            uint32_t discard = 0;
            (void)vprot_w((void*)(uintptr_t)base, 0x1000, old, &discard);
        }
    }

    args->result_code = SB_RC_OK;
    return SB_RC_OK;
}
