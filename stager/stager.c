// stager.c — TLS-callback bootstrap for single-file embed.
//
// Plays the host-side bootstrap role:
//   1. Windows loader invokes tls_callback() before main() runs.
//   2. tls_callback() reads g_cfg (filled by patch.py at patch time) to learn:
//        - Where the IAT slots for {LoadLibraryA, GetProcAddress, VirtualAlloc,
//          VirtualProtect, FlushInstructionCache, CreateThread} live inside
//          the host EXE (as RVAs)
//        - Total size of the embedded twtunnel.dll bytes
//        - Offset to those bytes (relative to the start of our section)
//   3. The first arg to a TLS callback IS the host's HMODULE — so we have its
//      runtime base. We use it to dereference each IAT slot, getting real
//      function addresses regardless of ASLR.
//   4. Build a loader_apis_t, CreateThread(worker), return immediately.
//   5. Worker thread calls LoadEmbeddedDll() — outside loader lock, so the
//      mapper is free to LoadLibraryA("secur32.dll") etc.
//
// Hard rules to keep this PIC (relocatable across image-base):
//   - NO external imports: zero IAT. Every API comes from the runtime-built
//     loader_apis_t.
//   - NO global pointers to anything outside this section. References inside
//     the section are RIP-relative, which the OS preserves on relocate.
//   - NO CRT calls (no memcpy/strcpy etc.). Hand-roll trivial ones inline.
//
// Build: see ../twtunnel/build.ps1 — adds /SECTION:.twtrdi,EWR /MAP

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "../twtunnel/embedded_loader.h"

// Force ALL code (stager's + the embedded_loader's, included below) into the
// .twtrdi section. The patcher extracts .twtrdi's bytes verbatim and stitches
// them into turtle-wow.exe; RIP-relative offsets between code and same-section
// data stay valid after relocate.
//
// MSVC won't let one section be both a code-seg and a const-seg, so we use two
// distinct names here and have the linker /MERGE them into one .twtrdi at link
// time. (Effect is identical — single contiguous output section.)
#pragma section(".twtdat", read, write)
#pragma code_seg(".twtcod")
#pragma const_seg(".twtdat")

// /O1 pattern-matches byte loops into `call memcpy` (and similar). We're
// linking /NODEFAULTLIB so no CRT — provide our own. `#pragma function(...)`
// disables the intrinsic-name conflict; the definitions land in .twtcod
// (active code_seg above) and get merged into .twtrdi at link time.
// Intrinsics we need (handled by compiler, no library call)
#include <intrin.h>

#pragma function(memcpy, memset)
void* __cdecl memcpy(void* dst, const void* src, size_t n) {
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    while (n--) *d++ = *s++;
    return dst;
}
void* __cdecl memset(void* dst, int v, size_t n) {
    unsigned char* d = (unsigned char*)dst;
    unsigned char c = (unsigned char)v;
    while (n--) *d++ = c;
    return dst;
}

// ---- in-section config struct, filled by patch.py ----

#pragma pack(push, 1)
typedef struct {
    DWORD magic[2];          // {0xDEADBEEF, 0xFEEDFACE} — locator for patcher
    DWORD iat_LoadLibraryA;  // RVA of host EXE's IAT slot for LoadLibraryA
    DWORD iat_GetProcAddress;
    DWORD iat_VirtualAlloc;
    DWORD iat_VirtualProtect;
    DWORD iat_FlushInstructionCache;
    DWORD iat_CreateThread;
    DWORD iat_OutputDebugStringA;  // optional, for diagnostics
    DWORD dll_size;          // bytes of embedded twtunnel.dll
    DWORD dll_offset;        // offset from &g_cfg to start of dll bytes (within our section)
    DWORD original_ep_rva;   // RVA of turtle-wow.exe's original EntryPoint
    DWORD reserved[4];
} stager_cfg_t;
#pragma pack(pop)

__declspec(allocate(".twtdat")) volatile stager_cfg_t g_cfg = {
    {0xDEADBEEF, 0xFEEDFACE},
    0, 0, 0, 0, 0, 0, 0,
    0, 0,
    0,
    {0, 0, 0, 0}
};

// ---- worker thread (runs OUTSIDE loader lock) ----

typedef struct {
    const void*       dll_base;
    SIZE_T            dll_size;
    loader_apis_t     apis;
} worker_arg_t;

static DWORD WINAPI worker(LPVOID arg) {
    worker_arg_t* w = (worker_arg_t*)arg;
    LoadEmbeddedDll(w->dll_base, w->dll_size, &w->apis);
    return 0;
}

// ---- TLS callback (host EXE entry) ----

// Helper: build a string on the stack one byte at a time so the compiler
// doesn't emit a reference to .rdata constants (which would be outside .twtrdi
// and thus invalid after the section gets relocated into turtle-wow.exe).
#define DBG(via, msg)                                                          \
    do {                                                                       \
        if ((via)) {                                                           \
            void (WINAPI *p)(LPCSTR) = (void (WINAPI*)(LPCSTR))(via);          \
            char b[64];                                                        \
            const char* s = (msg);                                             \
            int i = 0;                                                         \
            while (s[i] && i < 63) { b[i] = s[i]; i++; }                       \
            b[i] = 0;                                                          \
            p(b);                                                              \
        }                                                                     \
    } while (0)

// entry_stub — runs INSTEAD of turtle-wow.exe's original EntryPoint.
// Patcher rewrites AddressOfEntryPoint to point here; we do the tunnel work
// then forward to the original EP via a saved RVA + the image base we read
// from the PEB (no API call needed for that — __readgsqword is intrinsic).
//
// Why not TLS callbacks: empirically the OS silently skipped our IMAGE_TLS_-
// DIRECTORY entry on turtle-wow.exe even after clearing CFG/ASLR. EntryPoint
// hijacking sidesteps the TLS-validation path entirely.
// Note: the OS jumps INDIRECTLY to AddressOfEntryPoint. On CET-enabled CPUs +
// systems this requires an ENDBR64 (f3 0f 1e fa) at the target. MSVC has no
// portable _endbr64() intrinsic that links cleanly here. So patch.py prepends
// a 9-byte trampoline (ENDBR64 + JMP rel32) to the section and points
// AddressOfEntryPoint at THAT instead of at this function directly. From the
// trampoline we land here via a DIRECT branch, which CET doesn't validate.
void entry_stub(void) {
    // Image base via PEB: gs:[0x60] → PEB, PEB+0x10 → ImageBaseAddress
    BYTE* base = *(BYTE**)((BYTE*)__readgsqword(0x60) + 0x10);

    // Dereference each IAT slot to get the real (post-OS-resolution) API address
    FARPROC ll  = *(FARPROC*)(base + g_cfg.iat_LoadLibraryA);
    FARPROC gpa = *(FARPROC*)(base + g_cfg.iat_GetProcAddress);
    FARPROC va  = *(FARPROC*)(base + g_cfg.iat_VirtualAlloc);
    FARPROC vp  = *(FARPROC*)(base + g_cfg.iat_VirtualProtect);
    FARPROC fic = *(FARPROC*)(base + g_cfg.iat_FlushInstructionCache);
    FARPROC ct  = *(FARPROC*)(base + g_cfg.iat_CreateThread);
    FARPROC ods = g_cfg.iat_OutputDebugStringA
                    ? *(FARPROC*)(base + g_cfg.iat_OutputDebugStringA)
                    : 0;

    DBG(ods, "[twt] tls_callback entered\n");

    if (!ll || !gpa || !va || !ct) {
        DBG(ods, "[twt] FAIL: mandatory IAT NULL\n");
        return;
    }
    DBG(ods, "[twt] IAT resolved OK\n");

    // Construct loader_apis_t on the stack
    loader_apis_t apis;
    apis.LoadLibraryA = (HMODULE (WINAPI*)(LPCSTR))ll;
    apis.GetProcAddress = (FARPROC (WINAPI*)(HMODULE, LPCSTR))gpa;
    apis.VirtualAlloc = (LPVOID (WINAPI*)(LPVOID, SIZE_T, DWORD, DWORD))va;
    apis.VirtualProtect = (BOOL (WINAPI*)(LPVOID, SIZE_T, DWORD, PDWORD))vp;
    apis.FlushInstructionCache = (BOOL (WINAPI*)(HANDLE, LPCVOID, SIZE_T))fic;

    // Locate embedded DLL bytes: g_cfg.dll_offset is measured from &g_cfg
    const void* dll_bytes = (const BYTE*)&g_cfg + g_cfg.dll_offset;

    // Allocate worker arg via VirtualAlloc (no malloc — would need CRT)
    worker_arg_t* warg = (worker_arg_t*)
        apis.VirtualAlloc(NULL, sizeof(worker_arg_t),
                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!warg) return;

    warg->dll_base = dll_bytes;
    warg->dll_size = g_cfg.dll_size;
    // memcpy apis without using <string.h>
    {
        const BYTE* s = (const BYTE*)&apis;
        BYTE* d = (BYTE*)&warg->apis;
        for (SIZE_T i = 0; i < sizeof(apis); i++) d[i] = s[i];
    }

    // Fire-and-forget thread; we never join. CreateThread inside
    // DLL_PROCESS_ATTACH is OK because the OS queues the thread until loader
    // lock releases — by then we've returned.
    HANDLE (WINAPI *pCreateThread)(LPSECURITY_ATTRIBUTES, SIZE_T,
                                   LPTHREAD_START_ROUTINE, LPVOID,
                                   DWORD, LPDWORD)
        = (HANDLE (WINAPI*)(LPSECURITY_ATTRIBUTES, SIZE_T,
                             LPTHREAD_START_ROUTINE, LPVOID,
                             DWORD, LPDWORD))ct;

    // Pre-load secur32 + ws2_32 from main thread BEFORE spawning worker.
    // Reason: twtunnel.dll imports from secur32 (Schannel). When the worker
    // thread later LoadLibraryA's it, secur32's DllMain runs under loader lock
    // CONCURRENT with the main thread's mainCRTStartup which is also taking
    // loader lock for its own LoadLibraryA's (WebView2, d3d11, …) — deadlock /
    // race / AV territory. Pre-loading here means: secur32's DllMain happens
    // here, on main thread, before we hand control to mainCRTStartup. Worker
    // then sees a cold-cached secur32 (refcount++, no DllMain re-entry).
    DBG(ods, "[twt] pre-loading secur32 + ws2_32\n");
    apis.LoadLibraryA("secur32.dll");
    apis.LoadLibraryA("ws2_32.dll");
    apis.LoadLibraryA("crypt32.dll");

    DBG(ods, "[twt] about to CreateThread\n");
    HANDLE th = pCreateThread(NULL, 0, worker, warg, 0, NULL);
    (void)th;  // intentionally leaked — process owns it
    DBG(ods, th ? "[twt] CreateThread OK\n" : "[twt] FAIL: CreateThread NULL\n");


    // Forward to original EntryPoint. CRT EP never returns (calls ExitProcess
    // at end), so this is effectively a tail call.
    DBG(ods, "[twt] jumping to original EP\n");
    if (g_cfg.original_ep_rva) {
        void (*orig)(void) = (void(*)(void))(base + g_cfg.original_ep_rva);
        orig();
    }
}

// Pull in the manual mapper implementation as part of this TU so its code
// also lands in .twtrdi (under the active #pragma code_seg).
#include "../twtunnel/embedded_loader.c"

#pragma code_seg()
#pragma const_seg()
