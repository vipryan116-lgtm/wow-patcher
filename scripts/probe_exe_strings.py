"""Probe turtle-wow.exe for strings useful when reconstructing the Tauri
project (tauri version, bundle id, window config, plugin names, etc.).

Reads the EXE, scans .rdata for ASCII / UTF-16LE runs of length >= 6, and
greps for the patterns we care about.

Usage:
    python scripts/probe_exe_strings.py [exe_path]

Default exe path: D:\\Games\\turtle-wow.exe
"""

from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

DEFAULT_EXE = r"D:\Games\turtle-wow.exe"
MIN_RUN = 6


def parse_pe_sections(data: bytes):
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_off:pe_off + 4] == b"PE\x00\x00", "not a PE file"
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 0x14)[0]
    sect_start = pe_off + 0x18 + opt_size
    sections = []
    for i in range(num_sections):
        s = sect_start + i * 40
        name = data[s:s + 8].rstrip(b"\x00").decode("ascii", "replace")
        vsize = struct.unpack_from("<I", data, s + 8)[0]
        rva   = struct.unpack_from("<I", data, s + 12)[0]
        fsize = struct.unpack_from("<I", data, s + 16)[0]
        foff  = struct.unpack_from("<I", data, s + 20)[0]
        sections.append((name, vsize, rva, fsize, foff))
    return sections


def extract_ascii_runs(data: bytes, start: int, end: int, minrun: int):
    runs = []
    i = start
    while i < end:
        j = i
        while j < end and 0x20 <= data[j] < 0x7F:
            j += 1
        if j - i >= minrun:
            runs.append((i, data[i:j].decode("ascii", "replace")))
        i = j + 1
    return runs


def main():
    exe = Path(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_EXE)
    if not exe.exists():
        sys.exit(f"not found: {exe}")
    data = exe.read_bytes()
    sections = parse_pe_sections(data)

    # Focus on .rdata (where Rust string literals live)
    targets = [s for s in sections if s[0] in (".rdata", ".rodata", ".data")]
    all_runs: list[tuple[int, str]] = []
    for name, vsize, rva, fsize, foff in targets:
        print(f"[+] scanning {name}: file 0x{foff:08X}+0x{fsize:08X}")
        all_runs.extend(extract_ascii_runs(data, foff, foff + fsize, MIN_RUN))
    print(f"[+] total ASCII runs: {len(all_runs):,}")

    # Patterns we care about
    patterns = {
        "tauri version": re.compile(r"^tauri\s+\d+\.\d+", re.I),
        "bundle id (reverse-domain-like)": re.compile(r"^([a-z]{2,8}\.){2,}[A-Za-z0-9_-]+$"),
        "user-agent / cargo": re.compile(r"(cargo|rustc|wry|tao)/?\d+\.\d+", re.I),
        "plugin name": re.compile(r"^tauri-plugin-[a-z-]+$"),
        "plugin path-like": re.compile(r"plugin-[a-z-]+"),
        "turtle/launcher related": re.compile(r"(turtle|launcher|wow)", re.I),
        "window title": re.compile(r"(?i)Mysteries of Azeroth|Turtle WoW"),
        "tauri command name (snake_case)": re.compile(r"^(get_default_dir|run_detached|is_game_running|available_space|client_version|set_mpq_file|get_mpq_file|build_mpq|extract_mpq|update_file|prepare_self_update|git_clone|git_pull|git_push|git_status|git_change_remote)$"),
        "api endpoint path": re.compile(r"^/api/[a-z]+"),
        "default server url": re.compile(r"^https?://[a-z0-9.-]+\.[a-z]{2,}(:\d+)?(/.*)?$"),
        "JSON-ish blob": re.compile(r'^\{"[^"]{1,30}":'),
        "cert / version-style": re.compile(r"^v\d+\.\d+\.\d+"),
    }

    buckets: dict[str, set[str]] = {k: set() for k in patterns}
    seen_short: dict[str, int] = {}
    for off, s in all_runs:
        for key, pat in patterns.items():
            if pat.search(s):
                buckets[key].add(s)

    for key, vals in buckets.items():
        if not vals:
            continue
        print()
        print(f"=== {key} ({len(vals)} unique) ===")
        for v in sorted(vals)[:60]:
            print(f"   {v[:200]}")
        if len(vals) > 60:
            print(f"   ... and {len(vals) - 60} more")

    # Also surface any string that mentions "register" / "sign_in"
    # so we can verify the translation keys we plan to use.
    extra = [s for _, s in all_runs if re.search(r"sign_in\.|account_menu\.|sign_up", s)]
    if extra:
        print()
        print(f"=== translation-key-bearing runs ({len(extra)}) — preview ===")
        for s in sorted(set(extra))[:30]:
            print(f"   {s[:160]}")


if __name__ == "__main__":
    main()
