#ifndef TWTUNNEL_EMBEDDED_LOADER_H
#define TWTUNNEL_EMBEDDED_LOADER_H

#include <windows.h>

// Pre-resolved Win32 APIs that the manual mapper needs.
// For test_rdi.exe these are filled trivially via GetProcAddress on kernel32.
// For the embedded stager the patcher writes them by copying the host EXE's
// existing IAT slot values.
typedef struct {
    HMODULE (WINAPI *LoadLibraryA)(LPCSTR);
    FARPROC (WINAPI *GetProcAddress)(HMODULE, LPCSTR);
    LPVOID  (WINAPI *VirtualAlloc)(LPVOID, SIZE_T, DWORD, DWORD);
    BOOL    (WINAPI *VirtualProtect)(LPVOID, SIZE_T, DWORD, PDWORD);
    BOOL    (WINAPI *FlushInstructionCache)(HANDLE, LPCVOID, SIZE_T);
} loader_apis_t;

// Maps an in-memory copy of a DLL (passed as a contiguous disk-image buffer)
// into the current process and invokes its DllMain.
//
//   dll_disk: pointer to start of DLL file bytes (begins with "MZ")
//   dll_size: total byte length of those bytes
//   api: pointer to a populated loader_apis_t
//
// On success the embedded DLL has run its DllMain (DLL_PROCESS_ATTACH).
// On any structural failure we silently return — caller has no recovery path
// inside a TLS callback anyway.
void __cdecl LoadEmbeddedDll(const void* dll_disk, SIZE_T dll_size,
                             const loader_apis_t* api);

#endif
