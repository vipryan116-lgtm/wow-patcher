// twtunnel.dll — embedded TLS-over-443 tunnel for turtle-wow.exe
//
// Spawned via PE TLS callback in the patched turtle-wow.exe (see ../patch.py).
// On DLL_PROCESS_ATTACH starts a background thread:
//   1. bind 127.0.0.1:TWOW_TUNNEL_PORT (default 3724)
//   2. accept loop; for each client connection:
//      - TCP dial VPS:443
//      - Schannel TLS handshake (SNI = SNI_NAME, optional cert-SHA256 pin)
//      - bidirectional byte pump until either side closes
//
// Build-time config (override via -D):
//   VPS_HOST           - VPS IP/host          (default "194.29.186.208")
//   VPS_PORT           - VPS TCP port         (default 443)
//   SNI_NAME           - TLS SNI to send      (default "wow.local")
//   DEFAULT_LOCAL_PORT - fallback listen port (default 3724)
//   CERT_SHA256_HEX    - server cert pin      (default empty = unpinned)
//
// Runtime env overrides:
//   TWOW_TUNNEL_PORT - override local bind port
//   TWOW_VPS_HOST    - override VPS host
//   TWOW_VPS_PORT    - override VPS port
//   TWOW_DISABLE     - set to "1" to skip tunnel startup entirely
//
// If the local port is already bound (e.g. user's own realmd on 3724),
// we log via OutputDebugStringA and return — we DO NOT crash the host.

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#define SECURITY_WIN32
#include <security.h>
#include <schannel.h>
#include <sspi.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <malloc.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "crypt32.lib")
// 自更新: WinHTTP 拉 manifest + 文件; BCrypt 算 SHA-256 校验完整性
#include <winhttp.h>
#include <bcrypt.h>
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")

#ifndef VPS_HOST
#define VPS_HOST "194.29.186.208"
#endif
#ifndef VPS_PORT
#define VPS_PORT "443"
#endif
#ifndef SNI_NAME
#define SNI_NAME "wow.local"
#endif
#ifndef DEFAULT_LOCAL_PORT
#define DEFAULT_LOCAL_PORT 3724
#endif
#ifndef CERT_SHA256_HEX
#define CERT_SHA256_HEX ""
#endif

// Launcher backend URL stamped into the build. The Tauri launcher reads
// `serverUrl` from %APPDATA%\turtle-wow\preferences.json at startup; if empty
// it falls back to DefaultServerUrl (`https://launcher.turtlecraft.gg`) in
// src/server/stores/preferences.ts:8. By writing our chosen URL into that file
// before Tauri reads it (synchronously in DllMain) and re-writing it on every
// modification (watcher), we make the launcher point at a self-hosted backend
// without forcing the player into Dev Settings.
//
// Empty string (default) = no override; Tauri keeps using turtlecraft.gg.
#ifndef SERVER_URL
#define SERVER_URL ""
#endif

// 自更新: 编译时常量
// UPDATE_MANIFEST_URL 空 → 关掉自更新; 非空 → 后台线程定期拉 manifest 比对版本
// UPDATE_VERSION 是本次构建的"我自己是什么版本"标签, manifest.version > 我 → 下载新版
// 版本字符串语义: "X.Y.Z" 三段数字, 字典序里行不通(10 < 2), 自己写比较函数
#ifndef UPDATE_MANIFEST_URL
#define UPDATE_MANIFEST_URL ""
#endif
#ifndef UPDATE_VERSION
#define UPDATE_VERSION "1.0.0"
#endif

#define IO_BUF 16384

// 编译时 -DTWOW_DBG_LOG=1 开启磁盘日志 (落到 %TEMP%\twtunnel.log)。
// 默认关 (=0), 只走 OutputDebugStringA, 需要 DebugView 才看得见。
// 排障时 build.ps1 GUI 勾"调试日志"再 build, 一次性 patched-exe 给玩家收 log。
#ifndef TWOW_DBG_LOG
#define TWOW_DBG_LOG 0
#endif

static void dbg(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    OutputDebugStringA(buf);
#if TWOW_DBG_LOG
    // 路径只算一次, 留 static. fopen "ab" + fputs 单行写小串 Win 上够 atomic.
    static char g_logpath[MAX_PATH] = {0};
    if (!g_logpath[0]) {
        if (GetTempPathA(MAX_PATH, g_logpath) == 0) return;
        strcat_s(g_logpath, MAX_PATH, "twtunnel.log");
    }
    FILE *f = NULL;
    if (fopen_s(&f, g_logpath, "ab") == 0 && f) {
        SYSTEMTIME st; GetLocalTime(&st);
        fprintf(f, "[%04d-%02d-%02d %02d:%02d:%02d.%03d] %s",
            st.wYear, st.wMonth, st.wDay,
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, buf);
        fclose(f);
    }
#endif
}

// ---- Config resolution ---------------------------------------------------

typedef struct {
    char vps_host[256];
    char vps_port[16];
    char sni[256];
    char server_url[256];      // launcher backend URL, "" = no override
    unsigned short local_port;
    unsigned char  pin_sha256[32];
    int            pin_present;
} tunnel_cfg_t;

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int parse_pin(const char *hex, unsigned char out[32]) {
    int n = 0;
    while (*hex && n < 32) {
        if (*hex == ':' || *hex == ' ') { hex++; continue; }
        int hi = hex_nibble(*hex++);
        if (!*hex) return 0;
        int lo = hex_nibble(*hex++);
        if (hi < 0 || lo < 0) return 0;
        out[n++] = (unsigned char)((hi << 4) | lo);
    }
    return n == 32;
}

static void resolve_cfg(tunnel_cfg_t *c) {
    char buf[256];
    DWORD n;

    strcpy_s(c->vps_host,   sizeof(c->vps_host),   VPS_HOST);
    strcpy_s(c->vps_port,   sizeof(c->vps_port),   VPS_PORT);
    strcpy_s(c->sni,        sizeof(c->sni),        SNI_NAME);
    strcpy_s(c->server_url, sizeof(c->server_url), SERVER_URL);
    c->local_port = DEFAULT_LOCAL_PORT;
    c->pin_present = parse_pin(CERT_SHA256_HEX, c->pin_sha256);

    n = GetEnvironmentVariableA("TWOW_VPS_HOST", buf, sizeof(buf));
    if (n > 0 && n < sizeof(buf)) strcpy_s(c->vps_host, sizeof(c->vps_host), buf);

    n = GetEnvironmentVariableA("TWOW_VPS_PORT", buf, sizeof(buf));
    if (n > 0 && n < sizeof(buf)) strcpy_s(c->vps_port, sizeof(c->vps_port), buf);

    n = GetEnvironmentVariableA("TWOW_SNI", buf, sizeof(buf));
    if (n > 0 && n < sizeof(buf)) strcpy_s(c->sni, sizeof(c->sni), buf);

    n = GetEnvironmentVariableA("TWOW_TUNNEL_PORT", buf, sizeof(buf));
    if (n > 0 && n < sizeof(buf)) {
        int port = atoi(buf);
        if (port > 0 && port < 65536) c->local_port = (unsigned short)port;
    }

    n = GetEnvironmentVariableA("TWOW_SERVER_URL", buf, sizeof(buf));
    if (n > 0 && n < sizeof(buf)) strcpy_s(c->server_url, sizeof(c->server_url), buf);
}

// ---- launcher preferences.json patcher -----------------------------------
// Tauri's plugin-store writes preferences.json as a single-line compact JSON
// with no whitespace, like: {"language":"cn","mirror":"r2",...}. We do a
// targeted in-place edit of the `serverUrl` key without parsing the whole
// document — robust against new fields being added by future launcher
// versions, but fragile against drastic format changes (none observed so
// far in launcher v2.x).

static int find_appdata_preferences(char *out, size_t out_sz) {
    char appdata[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("APPDATA", appdata, sizeof(appdata));
    if (n == 0 || n >= sizeof(appdata)) return 0;
    _snprintf_s(out, out_sz, _TRUNCATE, "%s\\turtle-wow\\preferences.json", appdata);
    return 1;
}

static int patch_preferences_serverurl(const char *desired) {
    if (!desired || !*desired) return 1;  // no override configured

    char path[MAX_PATH];
    if (!find_appdata_preferences(path, sizeof(path))) return 0;

    // First-time shortcut: if value already correct, skip both read and write.
    {
        FILE *f = NULL;
        if (fopen_s(&f, path, "rb") == 0 && f) {
            char check[4096];
            size_t got = fread(check, 1, sizeof(check) - 1, f);
            fclose(f);
            check[got] = 0;
            char needle[320];
            _snprintf_s(needle, sizeof(needle), _TRUNCATE,
                        "\"serverUrl\":\"%s\"", desired);
            if (strstr(check, needle)) return 1;
        }
    }

    // Read whole file (preferences is tiny — single-digit KB)
    FILE *f = NULL;
    if (fopen_s(&f, path, "rb") != 0 || !f) {
        // File doesn't exist — create dir if needed + write seed
        char dir[MAX_PATH];
        _snprintf_s(dir, sizeof(dir), _TRUNCATE, "%s\\turtle-wow",
                    getenv("APPDATA"));
        CreateDirectoryA(dir, NULL);
        if (fopen_s(&f, path, "wb") != 0 || !f) return 0;
        fprintf(f, "{\"serverUrl\":\"%s\"}", desired);
        fclose(f);
        dbg("[twtunnel] seeded preferences.json with serverUrl=%s\n", desired);
        return 1;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > 65536) { fclose(f); return 0; }
    char *data = (char*)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)sz + 2);
    if (!data) { fclose(f); return 0; }
    size_t got = fread(data, 1, (size_t)sz, f);
    fclose(f);
    data[got] = 0;

    SIZE_T out_cap = (SIZE_T)sz + 512;
    char *out = (char*)HeapAlloc(GetProcessHeap(), 0, out_cap);
    if (!out) { HeapFree(GetProcessHeap(), 0, data); return 0; }
    size_t out_len = 0;

    char *p = strstr(data, "\"serverUrl\":");
    if (p) {
        // Replace existing value in place
        size_t prefix = (size_t)(p - data);
        memcpy(out, data, prefix);
        out_len = prefix;
        int wrote = _snprintf_s(out + out_len, out_cap - out_len, _TRUNCATE,
                                "\"serverUrl\":\"%s\"", desired);
        if (wrote > 0) out_len += (size_t)wrote;

        // Skip past existing key+value
        p += strlen("\"serverUrl\":");
        if (*p == '"') {
            p++;
            while (*p && *p != '"') { if (*p == '\\' && *(p+1)) p++; p++; }
            if (*p == '"') p++;
        } else {
            while (*p && *p != ',' && *p != '}') p++;
        }
        size_t rest = strlen(p);
        if (out_len + rest >= out_cap) {
            HeapFree(GetProcessHeap(), 0, data);
            HeapFree(GetProcessHeap(), 0, out);
            return 0;
        }
        memcpy(out + out_len, p, rest);
        out_len += rest;
    } else {
        // Insert before final '}'
        char *close = strrchr(data, '}');
        if (!close) {
            HeapFree(GetProcessHeap(), 0, data);
            HeapFree(GetProcessHeap(), 0, out);
            return 0;
        }
        size_t prefix = (size_t)(close - data);
        memcpy(out, data, prefix);
        out_len = prefix;
        // Comma needed if object isn't empty
        char *scan = close - 1;
        while (scan > data && (*scan == ' ' || *scan == '\t' ||
                               *scan == '\r' || *scan == '\n')) scan--;
        const char *sep = (scan > data && *scan != '{') ? "," : "";
        int wrote = _snprintf_s(out + out_len, out_cap - out_len, _TRUNCATE,
                                "%s\"serverUrl\":\"%s\"", sep, desired);
        if (wrote > 0) out_len += (size_t)wrote;
        size_t rest = strlen(close);
        memcpy(out + out_len, close, rest);
        out_len += rest;
    }

    if (fopen_s(&f, path, "wb") == 0 && f) {
        fwrite(out, 1, out_len, f);
        fclose(f);
        dbg("[twtunnel] preferences.json serverUrl -> %s\n", desired);
    }
    HeapFree(GetProcessHeap(), 0, data);
    HeapFree(GetProcessHeap(), 0, out);
    return 1;
}

// ---- Schannel TLS client -------------------------------------------------
//
// Minimal Schannel client: TCP dial, ClientHello, drive handshake until done.
// Schannel handles all the crypto; we just feed it bytes and pump output back.

typedef struct {
    SOCKET                sock;
    CredHandle            cred;
    CtxtHandle            ctx;
    SecPkgContext_StreamSizes sizes;
    unsigned char         rbuf[IO_BUF * 2];  // received-but-undecrypted
    int                   rbuf_len;
    int                   ctx_valid;
    int                   cred_valid;
} tls_t;

static void tls_close(tls_t *t) {
    if (t->ctx_valid) { DeleteSecurityContext(&t->ctx); t->ctx_valid = 0; }
    if (t->cred_valid) { FreeCredentialsHandle(&t->cred); t->cred_valid = 0; }
    if (t->sock != INVALID_SOCKET) { closesocket(t->sock); t->sock = INVALID_SOCKET; }
}

static int tcp_dial(const char *host, const char *port, SOCKET *out) {
    struct addrinfo hints = {0}, *res = NULL, *p;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0) return 0;
    SOCKET s = INVALID_SOCKET;
    for (p = res; p; p = p->ai_next) {
        s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        // NB: NO SO_RCVTIMEO / SO_SNDTIMEO. An earlier version set these to
        // 8 s for the connect phase but forgot to clear them afterward — recv
        // then timed out during in-game quiet periods (Schannel decrypt loop
        // saw `WSAETIMEDOUT`, broke out, tunnel collapsed ~5–8 s into
        // gameplay). WoW protocol uses application-level keepalives
        // (CMSG_KEEP_ALIVE @0x0407 every ~30 s); the TCP layer should be
        // pure blocking. Connect itself uses the OS default (~21 s on
        // Windows), which is fine.
        if (connect(s, p->ai_addr, (int)p->ai_addrlen) == 0) break;
        closesocket(s);
        s = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    if (s == INVALID_SOCKET) return 0;
    // Enable TCP keepalive so a half-dead VPS connection eventually surfaces
    // as a recv error instead of hanging the tunnel thread forever.
    BOOL ka = TRUE;
    setsockopt(*out = s, SOL_SOCKET, SO_KEEPALIVE, (char*)&ka, sizeof(ka));
    return 1;
}

static int tls_handshake(tls_t *t, const char *sni, const unsigned char *pin, int pin_present) {
    SCHANNEL_CRED cred = {0};
    cred.dwVersion = SCHANNEL_CRED_VERSION;
    cred.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS |
                   SCH_USE_STRONG_CRYPTO;
    cred.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT;

    if (AcquireCredentialsHandleA(NULL, (SEC_CHAR*)UNISP_NAME_A, SECPKG_CRED_OUTBOUND,
                                  NULL, &cred, NULL, NULL, &t->cred, NULL) != SEC_E_OK) {
        dbg("[twtunnel] AcquireCredentialsHandle failed\n");
        return 0;
    }
    t->cred_valid = 1;

    DWORD req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY |
                ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION;
    DWORD attrs = 0;
    SecBuffer outb = {0}; outb.BufferType = SECBUFFER_TOKEN;
    SecBufferDesc outd = {SECBUFFER_VERSION, 1, &outb};

    // Initial ClientHello
    SECURITY_STATUS st = InitializeSecurityContextA(&t->cred, NULL, (SEC_CHAR*)sni,
                                                    req, 0, 0, NULL, 0,
                                                    &t->ctx, &outd, &attrs, NULL);
    t->ctx_valid = 1;
    if (st != SEC_I_CONTINUE_NEEDED) {
        dbg("[twtunnel] ISC initial st=0x%lx\n", st);
        return 0;
    }
    if (outb.pvBuffer && outb.cbBuffer > 0) {
        send(t->sock, (char*)outb.pvBuffer, outb.cbBuffer, 0);
        FreeContextBuffer(outb.pvBuffer);
    }

    // Loop: read server bytes, drive context, send any output
    for (;;) {
        int n = recv(t->sock, (char*)(t->rbuf + t->rbuf_len),
                     (int)(sizeof(t->rbuf) - t->rbuf_len), 0);
        if (n <= 0) {
            dbg("[twtunnel] handshake recv ret=%d wsa=%d\n", n, WSAGetLastError());
            return 0;
        }
        t->rbuf_len += n;

        SecBuffer ib[2] = {0};
        ib[0].BufferType = SECBUFFER_TOKEN;
        ib[0].pvBuffer   = t->rbuf;
        ib[0].cbBuffer   = t->rbuf_len;
        ib[1].BufferType = SECBUFFER_EMPTY;
        SecBufferDesc ind = {SECBUFFER_VERSION, 2, ib};

        SecBuffer ob = {0}; ob.BufferType = SECBUFFER_TOKEN;
        SecBufferDesc od = {SECBUFFER_VERSION, 1, &ob};

        st = InitializeSecurityContextA(&t->cred, &t->ctx, (SEC_CHAR*)sni,
                                        req, 0, 0, &ind, 0,
                                        NULL, &od, &attrs, NULL);

        if (st == SEC_E_INCOMPLETE_MESSAGE) {
            // Need more bytes; keep buffer as-is
            continue;
        }
        if (ob.pvBuffer && ob.cbBuffer > 0) {
            send(t->sock, (char*)ob.pvBuffer, ob.cbBuffer, 0);
            FreeContextBuffer(ob.pvBuffer);
        }
        // If part of rbuf was leftover ciphertext for the app stream, preserve it
        if (ib[1].BufferType == SECBUFFER_EXTRA && ib[1].cbBuffer > 0) {
            memmove(t->rbuf, t->rbuf + (t->rbuf_len - ib[1].cbBuffer), ib[1].cbBuffer);
            t->rbuf_len = ib[1].cbBuffer;
        } else {
            t->rbuf_len = 0;
        }
        if (st == SEC_E_OK) break;
        if (st != SEC_I_CONTINUE_NEEDED) {
            dbg("[twtunnel] handshake st=0x%lx\n", st);
            return 0;
        }
    }

    // Optional cert pin
    if (pin_present) {
        PCCERT_CONTEXT remote = NULL;
        if (QueryContextAttributes(&t->ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote) != SEC_E_OK) {
            dbg("[twtunnel] cert query failed\n");
            return 0;
        }
        HCRYPTPROV prov = 0; HCRYPTHASH hash = 0;
        unsigned char digest[32]; DWORD dlen = 32;
        int ok = 0;
        if (CryptAcquireContextA(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            if (CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) {
                if (CryptHashData(hash, remote->pbCertEncoded, remote->cbCertEncoded, 0)) {
                    if (CryptGetHashParam(hash, HP_HASHVAL, digest, &dlen, 0) && dlen == 32) {
                        ok = (memcmp(digest, pin, 32) == 0);
                    }
                }
                CryptDestroyHash(hash);
            }
            CryptReleaseContext(prov, 0);
        }
        CertFreeCertificateContext(remote);
        if (!ok) {
            dbg("[twtunnel] cert pin MISMATCH\n");
            return 0;
        }
    }

    QueryContextAttributes(&t->ctx, SECPKG_ATTR_STREAM_SIZES, &t->sizes);
    return 1;
}

// Push (plaintext) app bytes out as TLS records
static int tls_send(tls_t *t, const unsigned char *buf, int len) {
    while (len > 0) {
        int chunk = len > (int)t->sizes.cbMaximumMessage ? (int)t->sizes.cbMaximumMessage : len;
        int total = t->sizes.cbHeader + chunk + t->sizes.cbTrailer;
        unsigned char *out = (unsigned char*)_alloca(total);
        memcpy(out + t->sizes.cbHeader, buf, chunk);

        SecBuffer sb[4] = {0};
        sb[0].BufferType = SECBUFFER_STREAM_HEADER;
        sb[0].pvBuffer   = out;
        sb[0].cbBuffer   = t->sizes.cbHeader;
        sb[1].BufferType = SECBUFFER_DATA;
        sb[1].pvBuffer   = out + t->sizes.cbHeader;
        sb[1].cbBuffer   = chunk;
        sb[2].BufferType = SECBUFFER_STREAM_TRAILER;
        sb[2].pvBuffer   = out + t->sizes.cbHeader + chunk;
        sb[2].cbBuffer   = t->sizes.cbTrailer;
        sb[3].BufferType = SECBUFFER_EMPTY;
        SecBufferDesc sd = {SECBUFFER_VERSION, 4, sb};

        if (EncryptMessage(&t->ctx, 0, &sd, 0) != SEC_E_OK) return 0;
        int wire = sb[0].cbBuffer + sb[1].cbBuffer + sb[2].cbBuffer;
        int sent = 0;
        while (sent < wire) {
            int n = send(t->sock, (char*)out + sent, wire - sent, 0);
            if (n <= 0) return 0;
            sent += n;
        }
        buf += chunk;
        len -= chunk;
    }
    return 1;
}

// Try to decrypt at least one app-data record from rbuf into out[].
// Returns plaintext byte count on success, -1 if more network bytes needed, 0 on error.
static int tls_decrypt(tls_t *t, unsigned char *out, int out_cap) {
    if (t->rbuf_len == 0) return -1;
    SecBuffer sb[4] = {0};
    sb[0].BufferType = SECBUFFER_DATA;
    sb[0].pvBuffer   = t->rbuf;
    sb[0].cbBuffer   = t->rbuf_len;
    sb[1].BufferType = SECBUFFER_EMPTY;
    sb[2].BufferType = SECBUFFER_EMPTY;
    sb[3].BufferType = SECBUFFER_EMPTY;
    SecBufferDesc sd = {SECBUFFER_VERSION, 4, sb};

    SECURITY_STATUS st = DecryptMessage(&t->ctx, &sd, 0, NULL);
    if (st == SEC_E_INCOMPLETE_MESSAGE) return -1;
    if (st != SEC_E_OK && st != SEC_I_RENEGOTIATE) return 0;

    int plain_len = 0;
    unsigned char *plain_ptr = NULL;
    unsigned char *extra_ptr = NULL;
    int extra_len = 0;
    for (int i = 0; i < 4; i++) {
        if (sb[i].BufferType == SECBUFFER_DATA) {
            plain_ptr = (unsigned char*)sb[i].pvBuffer;
            plain_len = sb[i].cbBuffer;
        } else if (sb[i].BufferType == SECBUFFER_EXTRA) {
            extra_ptr = (unsigned char*)sb[i].pvBuffer;
            extra_len = sb[i].cbBuffer;
        }
    }
    int n = plain_len > out_cap ? out_cap : plain_len;
    if (n > 0) memcpy(out, plain_ptr, n);

    if (extra_len > 0) {
        memmove(t->rbuf, extra_ptr, extra_len);
        t->rbuf_len = extra_len;
    } else {
        t->rbuf_len = 0;
    }
    return n;
}

// ---- Bidirectional pump --------------------------------------------------

typedef struct {
    SOCKET client;
    tls_t  tls;
} conn_t;

static DWORD WINAPI client_to_server(LPVOID arg) {
    conn_t *c = (conn_t*)arg;
    unsigned char buf[IO_BUF];
    for (;;) {
        int n = recv(c->client, (char*)buf, sizeof(buf), 0);
        if (n <= 0) break;
        if (!tls_send(&c->tls, buf, n)) break;
    }
    shutdown(c->tls.sock, SD_SEND);
    return 0;
}

static void serve_one(conn_t *c) {
    HANDLE up = CreateThread(NULL, 0, client_to_server, c, 0, NULL);
    unsigned char plain[IO_BUF];
    for (;;) {
        // Try to decrypt without reading network first
        int p = tls_decrypt(&c->tls, plain, sizeof(plain));
        if (p > 0) {
            int sent = 0;
            while (sent < p) {
                int s = send(c->client, (char*)plain + sent, p - sent, 0);
                if (s <= 0) goto done;
                sent += s;
            }
            continue;
        }
        if (p == 0) break;  // hard error
        // p == -1: need more bytes
        int n = recv(c->tls.sock, (char*)(c->tls.rbuf + c->tls.rbuf_len),
                     (int)(sizeof(c->tls.rbuf) - c->tls.rbuf_len), 0);
        if (n <= 0) break;
        c->tls.rbuf_len += n;
    }
done:
    // Tear down so the upstream pump (client_to_server) can NEVER outlive `c`.
    // handle_client frees `c` the instant we return; if `up` is still parked
    // in recv(c->client) or send(c->tls.sock) it then dereferences freed heap
    // — a use-after-free that silently kills the launcher process after a long
    // session (many connection cycles eventually hit the race window).
    //
    // The old code did `shutdown(c->client, SD_SEND)` (wrong direction — that
    // half-closes OUR send side, it does NOT wake a recv blocked on the client
    // socket) then joined with a 5 s timeout. On timeout the thread was still
    // live → UAF. Fix: closesocket() on the client socket — Winsock cancels any
    // pending blocking call other threads have on it (returns WSAENOTSOCK /
    // WSAEINTR), so `up`'s recv returns immediately; shutdown(SD_BOTH) on the
    // VPS socket wakes `up` if it's instead parked in send(). With both wakeups
    // guaranteed, the join needs NO timeout — INFINITE can't hang, and only an
    // unbounded join actually guarantees the thread is dead before the free.
    closesocket(c->client);
    c->client = INVALID_SOCKET;   // handle_client's later closesocket() no-ops
    shutdown(c->tls.sock, SD_BOTH);
    if (up) {
        WaitForSingleObject(up, INFINITE);
        CloseHandle(up);
    }
}

static DWORD WINAPI handle_client(LPVOID arg) {
    conn_t *c = (conn_t*)arg;
    tunnel_cfg_t *cfg = (tunnel_cfg_t*)((char*)c + sizeof(conn_t));

    SOCKET upstream = INVALID_SOCKET;
    if (!tcp_dial(cfg->vps_host, cfg->vps_port, &upstream)) {
        dbg("[twtunnel] dial %s:%s failed\n", cfg->vps_host, cfg->vps_port);
        closesocket(c->client);
        HeapFree(GetProcessHeap(), 0, c);
        return 1;
    }
    c->tls.sock = upstream;

    if (!tls_handshake(&c->tls, cfg->sni, cfg->pin_sha256, cfg->pin_present)) {
        tls_close(&c->tls);
        closesocket(c->client);
        HeapFree(GetProcessHeap(), 0, c);
        return 1;
    }

    serve_one(c);

    tls_close(&c->tls);
    closesocket(c->client);
    HeapFree(GetProcessHeap(), 0, c);
    return 0;
}

// ---- realmlist.wtf + Config.wtf rewriter (port of Go deploy/twow-launcher) -
//
// Tauri's Rust backend writes realmlist.wtf to "logon.turtle-server-eu.kz" on
// every host EXE startup (and possibly other moments — observed but not fully
// root-caused). The Go launcher works because it owns process startup and writes
// AFTER its own init. Inside Tauri we lose that ordering — so we run a watchdog
// thread that polls + rewrites for the first 60 s of process lifetime, with a
// no-op shortcut when the file already contains the target host string.

static int find_wow_dir(char *out, size_t out_sz) {
    char self_path[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, self_path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return 0;
    char *p = strrchr(self_path, '\\');
    if (!p) return 0;
    *p = 0;
    strcpy_s(out, out_sz, self_path);
    return 1;
}

static int find_wow_dir_w(WCHAR *out, size_t out_chars) {
    WCHAR self_path[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return 0;
    WCHAR *p = wcsrchr(self_path, L'\\');
    if (!p) return 0;
    *p = 0;
    wcscpy_s(out, out_chars, self_path);
    return 1;
}

// FILE_NOTIFY_INFORMATION.FileName is NOT NUL-terminated and is relative to
// the watched root (e.g. L"realmlist.wtf" or L"WTF\\Config.wtf"). Case-
// insensitive suffix-match keeps us tolerant of WoW directory layouts.
static int wide_ends_with_ci(const WCHAR *name, DWORD name_bytes, const WCHAR *suffix) {
    size_t name_chars = name_bytes / sizeof(WCHAR);
    size_t suffix_chars = wcslen(suffix);
    if (name_chars < suffix_chars) return 0;
    return _wcsnicmp(name + name_chars - suffix_chars, suffix, suffix_chars) == 0;
}

// Skip-if-already-correct heuristic: if `host` literal appears anywhere in the
// file we assume our last write is still standing.
static int file_already_has(const char *path, const char *needle) {
    FILE *f = NULL;
    if (fopen_s(&f, path, "rb") != 0 || !f) return 0;
    char buf[2048];
    size_t got = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[got] = 0;
    return strstr(buf, needle) != NULL;
}

// Port of Go writeRealmlist.
static int write_realmlist(const char *wow_dir, const char *host) {
    char path[MAX_PATH];
    _snprintf_s(path, sizeof(path), _TRUNCATE, "%s\\realmlist.wtf", wow_dir);
    if (file_already_has(path, host)) return 1;

    FILE *f = NULL;
    if (fopen_s(&f, path, "wb") != 0 || !f) return 0;
    fprintf(f, "set realmlist %s\r\nset patchlist %s\r\n", host, host);
    fclose(f);
    dbg("[twtunnel] rewrote realmlist.wtf -> %s\n", host);
    return 1;
}

// Port of Go patchConfigWtf. Reads file, line-by-line replaces
// `SET realmList ` and `SET patchlist ` prefix lines (case-sensitive like Go).
// Appends if either prefix wasn't seen.
static int patch_config_wtf(const char *wow_dir, const char *host) {
    char path[MAX_PATH];
    _snprintf_s(path, sizeof(path), _TRUNCATE, "%s\\WTF\\Config.wtf", wow_dir);

    // Specific shortcut: both `SET realmList "<host>"` AND `SET patchlist
    // "<host>"` must be present. A naive strstr-for-host shortcut would
    // false-positive because Config.wtf can end up with a stale `SET realmList`
    // line while the lowercase `SET patchlist` (added by an earlier rewrite)
    // still contains the host — the file "has" the host string but the
    // realmList line that WoW actually reads is wrong.
    {
        FILE *f = NULL;
        if (fopen_s(&f, path, "rb") == 0 && f) {
            char check[8192];
            size_t got = fread(check, 1, sizeof(check) - 1, f);
            fclose(f);
            check[got] = 0;
            char rn[300], pn[300];
            _snprintf_s(rn, sizeof(rn), _TRUNCATE, "SET realmList \"%s\"", host);
            _snprintf_s(pn, sizeof(pn), _TRUNCATE, "SET patchlist \"%s\"", host);
            if (strstr(check, rn) && strstr(check, pn)) return 1;
        }
    }

    FILE *f = NULL;
    if (fopen_s(&f, path, "rb") != 0 || !f) {
        // File doesn't exist — WoW will create one. Don't synthesize.
        return 1;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > 1024 * 1024) { fclose(f); return 0; }

    char *data = (char*)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)sz + 2);
    if (!data) { fclose(f); return 0; }
    size_t got = fread(data, 1, (size_t)sz, f);
    fclose(f);
    data[got] = '\n';
    data[got + 1] = 0;

    // Output buffer — generous (input + at most 2 appended lines + some slack)
    size_t out_cap = got + 1024;
    char *out = (char*)HeapAlloc(GetProcessHeap(), 0, out_cap);
    if (!out) { HeapFree(GetProcessHeap(), 0, data); return 0; }
    size_t out_len = 0;

    int saw_realm = 0, saw_patch = 0;
    char *line_start = data;
    char *end = data + got + 1;
    for (char *p = data; p < end; p++) {
        if (*p != '\n') continue;

        // Line is [line_start .. p), possibly with trailing \r
        size_t line_len = (size_t)(p - line_start);
        size_t trim_len = line_len;
        if (trim_len > 0 && line_start[trim_len - 1] == '\r') trim_len--;

        // Case-sensitive prefix match — matches Go's `HasPrefix`.
        if (trim_len >= 14 && memcmp(line_start, "SET realmList ", 14) == 0) {
            int n = _snprintf_s(out + out_len, out_cap - out_len, _TRUNCATE,
                                "SET realmList \"%s\"\n", host);
            if (n > 0) out_len += (size_t)n;
            saw_realm = 1;
        } else if (trim_len >= 14 && memcmp(line_start, "SET patchlist ", 14) == 0) {
            int n = _snprintf_s(out + out_len, out_cap - out_len, _TRUNCATE,
                                "SET patchlist \"%s\"\n", host);
            if (n > 0) out_len += (size_t)n;
            saw_patch = 1;
        } else {
            // Preserve the line (with its \r if it had one)
            if (out_len + line_len + 1 < out_cap) {
                memcpy(out + out_len, line_start, line_len);
                out_len += line_len;
                out[out_len++] = '\n';
            }
        }
        line_start = p + 1;
    }
    if (!saw_realm) {
        int n = _snprintf_s(out + out_len, out_cap - out_len, _TRUNCATE,
                            "SET realmList \"%s\"\n", host);
        if (n > 0) out_len += (size_t)n;
    }
    if (!saw_patch) {
        int n = _snprintf_s(out + out_len, out_cap - out_len, _TRUNCATE,
                            "SET patchlist \"%s\"\n", host);
        if (n > 0) out_len += (size_t)n;
    }

    if (fopen_s(&f, path, "wb") == 0 && f) {
        fwrite(out, 1, out_len, f);
        fclose(f);
        dbg("[twtunnel] rewrote Config.wtf realmList/patchlist -> %s\n", host);
    }
    HeapFree(GetProcessHeap(), 0, data);
    HeapFree(GetProcessHeap(), 0, out);
    return 1;
}

// Event-driven config watcher: blocks on ReadDirectoryChangesW for the host
// EXE's directory, reacts to realmlist.wtf / Config.wtf modifications by
// rewriting them with the desired VPS host. Zero CPU while idle; sub-10 ms
// reaction when Tauri (or anything else) touches the file.
//
// NB: bWatchSubtree=TRUE so we catch WTF\Config.wtf nested writes too.
// Our own writes also fire notifications — that's fine, the strstr shortcut
// in write_realmlist / patch_config_wtf no-ops once the host matches.
// Wrapper because both watcher + watchdog threads also need to maintain
// preferences.json. We pass the cfg struct (not just host) so they have the
// SERVER_URL too. Keep the existing API on the thread funcs by stashing cfg
// in a global — tunnel_main fills it before spawning the threads.
static tunnel_cfg_t g_cfg_for_threads;

static DWORD WINAPI config_watcher(LPVOID arg) {
    const char *host = (const char*)arg;
    WCHAR wow_dir_w[MAX_PATH];
    char  wow_dir_a[MAX_PATH];
    if (!find_wow_dir_w(wow_dir_w, MAX_PATH) || !find_wow_dir(wow_dir_a, MAX_PATH)) {
        dbg("[twtunnel] watcher: find_wow_dir failed\n");
        return 1;
    }
    HANDLE hDir = CreateFileW(wow_dir_w, FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hDir == INVALID_HANDLE_VALUE) {
        dbg("[twtunnel] watcher: CreateFileW err=%lu\n", GetLastError());
        return 1;
    }
    dbg("[twtunnel] watcher: armed on %s host=%s\n", wow_dir_a, host);

    // Initial write — seed all three files immediately so we don't wait for
    // Tauri to write before we act.
    write_realmlist(wow_dir_a, host);
    patch_config_wtf(wow_dir_a, host);
    patch_preferences_serverurl(g_cfg_for_threads.server_url);

    BYTE  buf[4096];
    DWORD bytes_returned;
    for (;;) {
        if (!ReadDirectoryChangesW(hDir, buf, sizeof(buf), TRUE,
                FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_FILE_NAME |
                FILE_NOTIFY_CHANGE_SIZE,
                &bytes_returned, NULL, NULL)) {
            dbg("[twtunnel] watcher: RDC err=%lu, retry in 1 s\n", GetLastError());
            Sleep(1000);
            continue;
        }
        if (bytes_returned == 0) continue;

        BYTE *p = buf;
        for (;;) {
            FILE_NOTIFY_INFORMATION *fni = (FILE_NOTIFY_INFORMATION*)p;
            if (wide_ends_with_ci(fni->FileName, fni->FileNameLength, L"realmlist.wtf")) {
                write_realmlist(wow_dir_a, host);
            } else if (wide_ends_with_ci(fni->FileName, fni->FileNameLength, L"Config.wtf")) {
                patch_config_wtf(wow_dir_a, host);
            }
            if (fni->NextEntryOffset == 0) break;
            p += fni->NextEntryOffset;
        }
    }
}

// Backup poll: in case ReadDirectoryChangesW drops a notification (its
// internal buffer can overflow if many writes happen in burst), we still
// re-verify every 5 s for the entire process lifetime. strstr shortcut
// means this is a no-op read when content is already correct.
static DWORD WINAPI config_watchdog(LPVOID arg) {
    const char *host = (const char*)arg;
    char wow_dir[MAX_PATH];
    if (!find_wow_dir(wow_dir, sizeof(wow_dir))) return 1;
    for (;;) {
        Sleep(5000);
        write_realmlist(wow_dir, host);
        patch_config_wtf(wow_dir, host);
        patch_preferences_serverurl(g_cfg_for_threads.server_url);
    }
}

// ---- Accept loop ---------------------------------------------------------

static DWORD WINAPI tunnel_main(LPVOID arg) {
    tunnel_cfg_t cfg;
    resolve_cfg(&cfg);

    char disable[8];
    if (GetEnvironmentVariableA("TWOW_DISABLE", disable, sizeof(disable)) > 0 &&
        disable[0] == '1') {
        dbg("[twtunnel] disabled via TWOW_DISABLE=1\n");
        return 0;
    }

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        dbg("[twtunnel] WSAStartup failed\n");
        return 1;
    }

    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) {
        dbg("[twtunnel] socket() failed\n");
        return 1;
    }

    int yes = 1;
    setsockopt(listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char*)&yes, sizeof(yes));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg.local_port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(listener, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        dbg("[twtunnel] bind 127.0.0.1:%d failed wsa=%d — tunnel disabled\n",
            cfg.local_port, WSAGetLastError());
        closesocket(listener);
        // Soft-fail: graceful return so host process is unaffected
        return 0;
    }
    if (listen(listener, 8) != 0) {
        dbg("[twtunnel] listen failed\n");
        closesocket(listener);
        return 1;
    }

    dbg("[twtunnel] up: 127.0.0.1:%d -> %s:%s (sni=%s pin=%d)\n",
        cfg.local_port, cfg.vps_host, cfg.vps_port, cfg.sni, cfg.pin_present);

    // Stash cfg for the thread funcs to pick up server_url etc. Then patch
    // preferences.json SYNCHRONOUSLY here (before threads start) so Tauri's
    // startup read sees our value even on a brand-new install where the file
    // was just created with defaults.
    g_cfg_for_threads = cfg;
    patch_preferences_serverurl(cfg.server_url);

    // Spawn the config watcher (event-driven, main reaction path) + watchdog
    // (5 s backup poll for the lifetime of the process). Both take vps_host
    // by pointer; cfg lives on this thread's stack but tunnel_main never
    // returns, so the pointers stay valid forever.
    {
        HANDLE w1 = CreateThread(NULL, 0, config_watcher,  cfg.vps_host, 0, NULL);
        HANDLE w2 = CreateThread(NULL, 0, config_watchdog, cfg.vps_host, 0, NULL);
        if (w1) CloseHandle(w1);
        if (w2) CloseHandle(w2);
    }

    for (;;) {
        SOCKET cli = accept(listener, NULL, NULL);
        if (cli == INVALID_SOCKET) {
            int err = WSAGetLastError();
            if (err == WSAEINTR || err == WSAENOTSOCK) break;
            continue;
        }
        // Per-client: conn_t followed by tunnel_cfg_t copy in one block
        size_t blk = sizeof(conn_t) + sizeof(tunnel_cfg_t);
        conn_t *c = (conn_t*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, blk);
        if (!c) { closesocket(cli); continue; }
        c->client = cli;
        c->tls.sock = INVALID_SOCKET;
        memcpy((char*)c + sizeof(conn_t), &cfg, sizeof(cfg));
        HANDLE th = CreateThread(NULL, 0, handle_client, c, 0, NULL);
        if (th) CloseHandle(th);
        else { closesocket(cli); HeapFree(GetProcessHeap(), 0, c); }
    }

    closesocket(listener);
    WSACleanup();
    return 0;
}

// ============================================================================
// 自更新 (Self-update)
// ============================================================================
//
// 流程:
//   [DllMain] PROCESS_ATTACH 时:
//      1. apply_pending_updates(): 把上次启动遗留的 *.new 文件 rename 替换 *.old → *
//      2. spawn tunnel_main (老逻辑)
//      3. UPDATE_MANIFEST_URL 非空时 spawn update_thread_proc
//
//   [update_thread_proc]:
//      Sleep 30s (让游戏启动)
//      while (1):
//          fetch UPDATE_MANIFEST_URL → JSON
//          if remote.version > UPDATE_VERSION (本次编译时烤进去的):
//              download exe_url → patched.exe.new.tmp
//              verify SHA-256
//              rename .new.tmp → .new
//              download dll_url → twtunnel.dll.new.tmp + verify + rename
//          sleep 1h
//
// 关键: 当前进程跑老代码 (DLL 已经在内存里). .new 文件落盘但不替换运行中的文件.
// 下次启动时 apply_pending_updates() 把 .new 提升为主名, 新进程加载新代码.

// 版本比较: "1.10.2" > "1.9.5" (按 . 分段比 int, 不按字符串)
// 返回 -1 / 0 / 1 类似 strcmp
static int cmp_versions(const char *a, const char *b) {
    while (*a || *b) {
        int va = 0, vb = 0;
        while (*a && *a != '.') { if (*a >= '0' && *a <= '9') va = va * 10 + (*a - '0'); a++; }
        while (*b && *b != '.') { if (*b >= '0' && *b <= '9') vb = vb * 10 + (*b - '0'); b++; }
        if (va < vb) return -1;
        if (va > vb) return  1;
        if (*a == '.') a++;
        if (*b == '.') b++;
    }
    return 0;
}

// 拿到当前 EXE + DLL 的绝对路径
static int get_module_paths(HINSTANCE hinst_dll, wchar_t *exe_path, size_t exe_sz,
                             wchar_t *dll_path, size_t dll_sz) {
    DWORD n;
    n = GetModuleFileNameW(NULL, exe_path, (DWORD)exe_sz);
    if (n == 0 || n >= exe_sz) return 0;
    n = GetModuleFileNameW(hinst_dll, dll_path, (DWORD)dll_sz);
    if (n == 0 || n >= dll_sz) return 0;
    return 1;
}

// 启动时清理 + 应用上次下载的更新
// 原则: .old 是上次替换出去的旧文件 (可能仍被本进程 mmap, 但本进程 exit 后能删);
//       .new 是后台下完没替换的新文件; .new.tmp 是下载中途的临时文件.
// 操作顺序保证可重入: 先删 .old, 再 .new → 主名, 再删过时 .new.tmp。
//
// v1.0.2: swap 成功后立刻删 .old. PE loader 用 FILE_SHARE_DELETE 打开 EXE/DLL,
// 所以 DeleteFile 在 mmap 状态下也能 mark-for-delete-on-close. 双保险:
// 也 MoveFileEx + MOVEFILE_DELAY_UNTIL_REBOOT 让 OS 重启时兜底清。
static void apply_pending_updates(const wchar_t *exe_path, const wchar_t *dll_path) {
    wchar_t buf[MAX_PATH + 32];
    const wchar_t *paths[2] = { exe_path, dll_path };
    for (int i = 0; i < 2; i++) {
        // 删上次的 .old (DeleteFile 即使文件 mmap 也会标记延迟删除)
        _snwprintf_s(buf, _countof(buf), _TRUNCATE, L"%s.old", paths[i]);
        DeleteFileW(buf);
        // 删孤儿 .new.tmp (下载中断遗留)
        _snwprintf_s(buf, _countof(buf), _TRUNCATE, L"%s.new.tmp", paths[i]);
        DeleteFileW(buf);
        // .new 存在 → 把当前主文件改名 .old, .new 提为主名
        wchar_t newpath[MAX_PATH + 32];
        _snwprintf_s(newpath, _countof(newpath), _TRUNCATE, L"%s.new", paths[i]);
        DWORD attr = GetFileAttributesW(newpath);
        if (attr == INVALID_FILE_ATTRIBUTES) continue;
        // 我们正运行着主文件, Windows 允许 rename open file (Vista+)
        _snwprintf_s(buf, _countof(buf), _TRUNCATE, L"%s.old", paths[i]);
        if (!MoveFileExW(paths[i], buf, MOVEFILE_REPLACE_EXISTING)) {
            dbg("[update] rename %ls -> .old failed err=%lu\n", paths[i], GetLastError());
            continue;
        }
        if (!MoveFileExW(newpath, paths[i], 0)) {
            dbg("[update] rename .new -> %ls failed err=%lu\n", paths[i], GetLastError());
            // 回滚
            MoveFileExW(buf, paths[i], MOVEFILE_REPLACE_EXISTING);
            continue;
        }
        dbg("[update] applied: %ls (.new -> main)\n", paths[i]);
        // 立刻清掉刚生成的 .old: PE loader 用 FILE_SHARE_DELETE 打开 DLL/EXE,
        // DeleteFile 在 mmap 状态下成功 mark-for-delete-on-close; 玩家正常关
        // launcher 时所有句柄释放, OS 自动真删。
        // (v1.0.2 这里还跟了一行 MoveFileEx MOVEFILE_DELAY_UNTIL_REBOOT 作为兜底,
        //  但 v1.0.3 删了 — 写 HKLM PendingFileRenameOperations 要 admin, 玩家
        //  双击没 UAC, 那行永远 silently 失败, 是死代码。详见
        //  [[env-movefile-delay-until-reboot-admin]])
        DeleteFileW(buf);
    }
}

// WinHTTP GET — 自动 follow redirects, 用系统证书库校验 (LE 链路无忧)
// 调用者负责 free(*out). 返回 1 = 成功, 0 = 失败.
static int winhttp_get(const wchar_t *url, BYTE **out, DWORD *out_len) {
    *out = NULL;
    *out_len = 0;
    URL_COMPONENTSW uc = { sizeof(uc) };
    wchar_t hostbuf[256], pathbuf[1024];
    uc.lpszHostName = hostbuf;     uc.dwHostNameLength     = _countof(hostbuf);
    uc.lpszUrlPath  = pathbuf;     uc.dwUrlPathLength      = _countof(pathbuf);
    if (!WinHttpCrackUrl(url, 0, 0, &uc)) return 0;

    HINTERNET hSes = WinHttpOpen(L"twtunnel-update/1.0",
                                  WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSes) return 0;
    HINTERNET hCon = WinHttpConnect(hSes, hostbuf, uc.nPort, 0);
    if (!hCon) { WinHttpCloseHandle(hSes); return 0; }
    DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hReq = WinHttpOpenRequest(hCon, L"GET", pathbuf, NULL,
                                         WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                         flags);
    if (!hReq) { WinHttpCloseHandle(hCon); WinHttpCloseHandle(hSes); return 0; }

    BOOL ok = WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                  WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
              WinHttpReceiveResponse(hReq, NULL);
    if (!ok) goto fail;

    // 检查 HTTP 状态码
    DWORD status = 0, slen = sizeof(status);
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                         NULL, &status, &slen, NULL);
    if (status != 200) { dbg("[update] http %lu\n", status); goto fail; }

    // 渐进读取
    DWORD cap = 0;
    BYTE *buf = NULL;
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hReq, &avail)) goto fail;
        if (avail == 0) break;
        // 上限 50MB, 防恶意 manifest
        if (*out_len + avail > 50 * 1024 * 1024) goto fail;
        if (*out_len + avail > cap) {
            cap = (*out_len + avail) * 2;
            BYTE *nb = (BYTE*)realloc(buf, cap);
            if (!nb) goto fail;
            buf = nb;
        }
        DWORD got = 0;
        if (!WinHttpReadData(hReq, buf + *out_len, avail, &got)) goto fail;
        *out_len += got;
        if (got == 0) break;
    }
    *out = buf;
    WinHttpCloseHandle(hReq); WinHttpCloseHandle(hCon); WinHttpCloseHandle(hSes);
    return 1;
fail:
    if (buf) free(buf);
    WinHttpCloseHandle(hReq); WinHttpCloseHandle(hCon); WinHttpCloseHandle(hSes);
    return 0;
}

// BCrypt SHA-256, hex 输出到 out (至少 65 字节, 包含 NUL)
static int compute_sha256(const BYTE *data, DWORD len, char out[65]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    BYTE digest[32];
    NTSTATUS st;
    int ok = 0;
    st = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (st != 0) goto end;
    st = BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0);
    if (st != 0) goto end;
    st = BCryptHashData(hHash, (PUCHAR)data, len, 0);
    if (st != 0) goto end;
    st = BCryptFinishHash(hHash, digest, sizeof(digest), 0);
    if (st != 0) goto end;
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i*2]   = hex[digest[i] >> 4];
        out[i*2+1] = hex[digest[i] & 0xF];
    }
    out[64] = 0;
    ok = 1;
end:
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

// 从一段 JSON 文本里抽 "key":"value" 的 value, 复制到 out (最多 out_sz-1 字节 + NUL).
// 简化解析: 不考虑转义, 不考虑数字 / bool / null. 我们的 manifest 全是 string 字段.
static int json_extract(const char *json, const char *key, char *out, size_t out_sz) {
    char needle[64];
    _snprintf_s(needle, sizeof(needle), _TRUNCATE, "\"%s\"", key);
    const char *p = strstr(json, needle);
    if (!p) return 0;
    p += strlen(needle);
    // 跳过空白 + ':' + 空白
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ':') p++;
    if (*p != '"') return 0;
    p++;
    size_t n = 0;
    while (*p && *p != '"' && n + 1 < out_sz) {
        out[n++] = *p++;
    }
    out[n] = 0;
    return *p == '"';
}

// 下载到文件, 写完算 SHA-256, 跟期望比对, 不匹配就删, 匹配就 rename .new.tmp → .new
//
// v1.0.2 优化: 先读主文件算 SHA, 已经是期望值就直接 return 1 不下。
// 治"load-before-DllMain"的回归: swap 后磁盘已是新版, 内存还跑旧 UPDATE_VERSION,
// 不加这个检查会触发一次浪费的下载 (.new SHA == main SHA == manifest SHA)。
static int download_and_verify(const wchar_t *url, const wchar_t *target_path,
                                const char *expected_sha) {
    // 主文件已经是期望 SHA → 跳。CreateFile 用 FILE_SHARE_* 全开, mmap 状态下也能读。
    HANDLE h = CreateFileW(target_path, GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz = {0};
        if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart < 100LL * 1024 * 1024) {
            DWORD size = (DWORD)sz.QuadPart;
            BYTE *existing = (BYTE*)malloc(size);
            if (existing) {
                DWORD read_n = 0;
                if (ReadFile(h, existing, size, &read_n, NULL) && read_n == size) {
                    char got_sha[65];
                    if (compute_sha256(existing, size, got_sha) &&
                        _stricmp(got_sha, expected_sha) == 0) {
                        free(existing);
                        CloseHandle(h);
                        dbg("[update] %ls already at expected SHA, skip download\n", target_path);
                        return 1;
                    }
                }
                free(existing);
            }
        }
        CloseHandle(h);
    }

    BYTE *body = NULL;
    DWORD body_len = 0;
    if (!winhttp_get(url, &body, &body_len)) { dbg("[update] dl fail\n"); return 0; }
    char got_sha[65];
    if (!compute_sha256(body, body_len, got_sha)) { free(body); return 0; }
    if (_stricmp(got_sha, expected_sha) != 0) {
        dbg("[update] sha mismatch: got=%s expected=%s\n", got_sha, expected_sha);
        free(body);
        return 0;
    }
    // 写 .new.tmp 再 rename 成 .new (原子)
    wchar_t tmp[MAX_PATH + 32], dst[MAX_PATH + 32];
    _snwprintf_s(tmp, _countof(tmp), _TRUNCATE, L"%s.new.tmp", target_path);
    _snwprintf_s(dst, _countof(dst), _TRUNCATE, L"%s.new",     target_path);
    HANDLE hOut = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, NULL);
    if (hOut == INVALID_HANDLE_VALUE) { free(body); return 0; }
    DWORD written = 0;
    BOOL ok = WriteFile(hOut, body, body_len, &written, NULL) && written == body_len;
    CloseHandle(hOut);
    free(body);
    if (!ok) { DeleteFileW(tmp); return 0; }
    if (!MoveFileExW(tmp, dst, MOVEFILE_REPLACE_EXISTING)) { DeleteFileW(tmp); return 0; }
    dbg("[update] downloaded %ls (%lu bytes, sha=%s)\n", dst, body_len, got_sha);
    return 1;
}

// ASCII URL → wide (manifest 字段是 ASCII URL, 不会有非 ASCII)
static void ascii_to_wide(const char *s, wchar_t *w, size_t w_sz) {
    size_t n = 0;
    while (s[n] && n + 1 < w_sz) { w[n] = (wchar_t)(unsigned char)s[n]; n++; }
    w[n] = 0;
}

// 后台 update 线程: sleep → fetch → 比版本 → 下载 → 写 .new → sleep 1h → loop
typedef struct {
    wchar_t exe_path[MAX_PATH];
    wchar_t dll_path[MAX_PATH];
} update_thread_args_t;

static DWORD WINAPI update_thread_proc(LPVOID arg) {
    update_thread_args_t *a = (update_thread_args_t*)arg;

    // 等 30s 让游戏先启动 + 避免开机风暴
    Sleep(30 * 1000);

    for (;;) {
        wchar_t murl[1024];
        ascii_to_wide(UPDATE_MANIFEST_URL, murl, _countof(murl));

        BYTE *body = NULL;
        DWORD body_len = 0;
        if (!winhttp_get(murl, &body, &body_len)) {
            dbg("[update] manifest fetch failed, retry in 1h\n");
            Sleep(60 * 60 * 1000);
            continue;
        }
        // 弄个 NUL 终止副本给 json parser
        char *json = (char*)malloc(body_len + 1);
        if (!json) { free(body); Sleep(60 * 60 * 1000); continue; }
        memcpy(json, body, body_len);
        json[body_len] = 0;
        free(body);

        char remote_ver[32] = {0};
        char exe_url[1024]  = {0};
        char exe_sha[65]    = {0};
        char dll_url[1024]  = {0};
        char dll_sha[65]    = {0};
        json_extract(json, "version",    remote_ver, sizeof(remote_ver));
        json_extract(json, "exe_url",    exe_url,    sizeof(exe_url));
        json_extract(json, "exe_sha256", exe_sha,    sizeof(exe_sha));
        json_extract(json, "dll_url",    dll_url,    sizeof(dll_url));
        json_extract(json, "dll_sha256", dll_sha,    sizeof(dll_sha));
        free(json);

        if (!remote_ver[0]) { dbg("[update] no version in manifest\n"); Sleep(60*60*1000); continue; }

        if (cmp_versions(remote_ver, UPDATE_VERSION) > 0) {
            dbg("[update] %s -> %s, downloading\n", UPDATE_VERSION, remote_ver);
            int exe_ok = 1, dll_ok = 1;
            if (exe_url[0] && exe_sha[0]) {
                wchar_t wurl[1024]; ascii_to_wide(exe_url, wurl, _countof(wurl));
                exe_ok = download_and_verify(wurl, a->exe_path, exe_sha);
            }
            if (dll_url[0] && dll_sha[0]) {
                wchar_t wurl[1024]; ascii_to_wide(dll_url, wurl, _countof(wurl));
                dll_ok = download_and_verify(wurl, a->dll_path, dll_sha);
            }
            if (exe_ok && dll_ok) {
                dbg("[update] %s ready — applies on next launch\n", remote_ver);
            } else {
                dbg("[update] partial fail; will retry next cycle\n");
            }
        }
        Sleep(60 * 60 * 1000);  // 每小时一次
    }
}

// ---- DLL entry -----------------------------------------------------------

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)hinst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinst);

        // 自更新: 先应用上次的 .new 文件 (本进程仍跑老代码, 下次启动用新)
        // 再 spawn 后台 update_thread 拉新版到 .new
        static wchar_t exe_path[MAX_PATH], dll_path[MAX_PATH];
        if (get_module_paths(hinst, exe_path, _countof(exe_path),
                             dll_path, _countof(dll_path))) {
            apply_pending_updates(exe_path, dll_path);
            if (UPDATE_MANIFEST_URL[0]) {
                static update_thread_args_t uargs;
                wcscpy_s(uargs.exe_path, _countof(uargs.exe_path), exe_path);
                wcscpy_s(uargs.dll_path, _countof(uargs.dll_path), dll_path);
                HANDLE uth = CreateThread(NULL, 0, update_thread_proc, &uargs, 0, NULL);
                if (uth) CloseHandle(uth);
            }
        }

        HANDLE th = CreateThread(NULL, 0, tunnel_main, NULL, 0, NULL);
        if (th) CloseHandle(th);
    }
    return TRUE;
}

// Optional explicit export so a host that wants to call us directly can.
__declspec(dllexport) void __cdecl twtunnel_start(void) {
    HANDLE th = CreateThread(NULL, 0, tunnel_main, NULL, 0, NULL);
    if (th) CloseHandle(th);
}
