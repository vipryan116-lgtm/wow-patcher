// test_rdi.c — standalone validator for embedded_loader.c
//
// 1. ReadFile twtunnel.dll into a buffer
// 2. Fill loader_apis_t directly (kernel32 is loaded normally for us)
// 3. Call LoadEmbeddedDll — should run twtunnel.dll's DllMain → start tunnel thread
// 4. Sleep + check that 127.0.0.1:TWOW_TUNNEL_PORT now listens
//
// If this passes we've validated the manual mapper independent of the PE patcher.
// (Advisor's order-of-operations point 2.)

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>

#pragma comment(lib, "ws2_32.lib")

#include "embedded_loader.h"

static unsigned char* read_all(const char* path, SIZE_T* out_size) {
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        printf("[FAIL] CreateFile %s err=%lu\n", path, GetLastError());
        return NULL;
    }
    LARGE_INTEGER li;
    GetFileSizeEx(h, &li);
    DWORD sz = (DWORD)li.QuadPart;
    unsigned char* buf = (unsigned char*)VirtualAlloc(NULL, sz,
                                                     MEM_COMMIT | MEM_RESERVE,
                                                     PAGE_READWRITE);
    DWORD got = 0;
    ReadFile(h, buf, sz, &got, NULL);
    CloseHandle(h);
    if (got != sz) {
        printf("[FAIL] read %lu of %lu\n", got, sz);
        return NULL;
    }
    *out_size = sz;
    return buf;
}

static int check_listener(int port) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    DWORD tmo = 500;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&tmo, sizeof(tmo));
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc = connect(s, (struct sockaddr*)&a, sizeof(a));
    closesocket(s);
    WSACleanup();
    return rc == 0;
}

int main(int argc, char** argv) {
    const char* dll = (argc >= 2) ? argv[1] : "build\\twtunnel.dll";

    SIZE_T sz;
    unsigned char* buf = read_all(dll, &sz);
    if (!buf) return 1;
    printf("[ok] read %s (%llu bytes)\n", dll, (unsigned long long)sz);

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    loader_apis_t api = {0};
    api.LoadLibraryA = (HMODULE (WINAPI*)(LPCSTR))GetProcAddress(k32, "LoadLibraryA");
    api.GetProcAddress = (FARPROC (WINAPI*)(HMODULE, LPCSTR))GetProcAddress(k32, "GetProcAddress");
    api.VirtualAlloc = (LPVOID (WINAPI*)(LPVOID, SIZE_T, DWORD, DWORD))GetProcAddress(k32, "VirtualAlloc");
    api.VirtualProtect = (BOOL (WINAPI*)(LPVOID, SIZE_T, DWORD, PDWORD))GetProcAddress(k32, "VirtualProtect");
    api.FlushInstructionCache = (BOOL (WINAPI*)(HANDLE, LPCVOID, SIZE_T))GetProcAddress(k32, "FlushInstructionCache");

    if (!api.LoadLibraryA || !api.GetProcAddress || !api.VirtualAlloc) {
        printf("[FAIL] API resolution\n");
        return 1;
    }
    printf("[ok] API table populated\n");

    printf("[..] calling LoadEmbeddedDll ...\n");
    LoadEmbeddedDll(buf, sz, &api);
    printf("[ok] LoadEmbeddedDll returned\n");

    Sleep(1500);

    int port = 3724;
    char buf2[16];
    if (GetEnvironmentVariableA("TWOW_TUNNEL_PORT", buf2, sizeof(buf2)) > 0) {
        port = atoi(buf2);
    }
    printf("[..] checking 127.0.0.1:%d ...\n", port);
    int up = check_listener(port);
    if (up) {
        printf("[PASS] tunnel listener up on 127.0.0.1:%d — manual mapper works.\n", port);
        return 0;
    } else {
        printf("[FAIL] no listener on 127.0.0.1:%d\n", port);
        printf("       (Maybe port conflict; try setting TWOW_TUNNEL_PORT)\n");
        return 1;
    }
}
