"""repack_assets.py — write modified Tauri frontend assets back into an EXE.

Pipeline position:
  build.ps1 calls patch.py first to inject twtunnel.dll into turtle-wow.exe
  (adds .twtimp section). Then this script takes that EXE plus a directory
  whose layout mirrors what extract_assets.py produces (index.html + assets/)
  and writes a new EXE in which the phf::Map asset table points at our
  modified files instead of the originals.

How it works:
  1. Scan the EXE's .rdata for the phf::Map entry array (32-byte tuples,
     same heuristic as extract_assets.py).
  2. For each entry, look up the matching file under <assets_dir>. Brotli-
     compress it and compare to the EXE's existing val blob; if different,
     it's a "modified asset".
  3. If nothing changed, copy the EXE through unchanged.
  4. Otherwise append a new section `.twasset` containing the modified
     compressed blobs (8-byte aligned). Patch each phf::Map entry's val_ptr
     and val_len fields in .rdata to point into the new section. Update PE
     headers (NumberOfSections, SizeOfImage, append section header).

Usage:
  python repack_assets.py <input.exe> <assets_dir> <output.exe>
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import brotli  # type: ignore

# Reuse the PE parsing + phf-table scanner from extract_assets.py — they're
# already proven and avoid duplicating the heuristic.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from extract_assets import (  # noqa: E402
    parse_pe_sections,
    va_to_off,
    find_asset_table,
)


# Section flags / layout constants
SCN_CNT_INITIALIZED_DATA = 0x00000040
SCN_MEM_READ             = 0x40000000

NEW_SECTION_NAME = b".twasset"  # exactly 8 bytes — PE section names are 8 bytes

ENTRY_SIZE = 32  # phf::Map entry: 4 u64 fields (key_ptr/key_len/val_ptr/val_len)


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def read_pe_header_fields(data: bytes):
    """Return a dict of the PE header fields we'll need to patch."""
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_off:pe_off + 4] == b"PE\x00\x00", "not a PE file"
    n_sections   = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size     = struct.unpack_from("<H", data, pe_off + 0x14)[0]
    magic        = struct.unpack_from("<H", data, pe_off + 0x18)[0]
    if magic != 0x20B:
        sys.exit("Not a PE32+ (x64) image — refusing")
    image_base   = struct.unpack_from("<Q", data, pe_off + 0x18 + 0x18)[0]
    section_align = struct.unpack_from("<I", data, pe_off + 0x18 + 0x20)[0]
    file_align    = struct.unpack_from("<I", data, pe_off + 0x18 + 0x24)[0]
    size_of_image    = struct.unpack_from("<I", data, pe_off + 0x18 + 0x38)[0]
    size_of_headers  = struct.unpack_from("<I", data, pe_off + 0x18 + 0x3C)[0]
    return {
        "pe_off":          pe_off,
        "coff_off":        pe_off + 4,
        "opt_hdr_off":     pe_off + 0x18,
        "n_sections":      n_sections,
        "opt_size":        opt_size,
        "image_base":      image_base,
        "section_align":   section_align,
        "file_align":      file_align,
        "size_of_image":   size_of_image,
        "size_of_headers": size_of_headers,
        # offsets of fields we may patch:
        "off_n_sections":  pe_off + 4 + 2,            # FILE_HEADER.NumberOfSections (u16)
        "off_size_image":  pe_off + 0x18 + 0x38,      # OPTIONAL_HEADER.SizeOfImage (u32)
        "off_checksum":    pe_off + 0x18 + 0x40,      # OPTIONAL_HEADER.CheckSum (u32)
        "section_table_off": pe_off + 4 + 20 + opt_size,
    }


def collect_modified_assets(data: bytes, table_off: int, count: int,
                            image_base: int, sections,
                            assets_dir: Path,
                            verbose: bool = True):
    """Return list of dicts describing every asset whose on-disk version
    differs from what's currently inside the EXE."""
    modified = []
    skipped_missing = 0
    skipped_unchanged = 0

    for i in range(count):
        eoff = table_off + i * ENTRY_SIZE
        key_ptr, key_len, val_ptr, val_len = struct.unpack_from(
            "<QQQQ", data, eoff
        )

        # Resolve key + current val
        koff, _ = va_to_off(key_ptr, image_base, sections)
        voff, _ = va_to_off(val_ptr, image_base, sections)
        key = data[koff:koff + key_len].decode("utf-8")
        orig_blob = bytes(data[voff:voff + val_len])

        # Map key (e.g. "/assets/index-D4LZleiB.js") → file under assets_dir
        rel = key.lstrip("/")
        target = assets_dir.joinpath(*rel.split("/"))
        if not target.exists():
            # File was extracted at some point but is now missing locally —
            # leave the original blob in place rather than nuking the asset.
            if verbose:
                print(f"  [skip-missing] {key}  (not in assets_dir)")
            skipped_missing += 1
            continue

        new_raw = target.read_bytes()
        # Compare RAW decoded bytes, not compressed blobs — our brotli
        # parameters (quality, mode) almost certainly differ from whatever
        # the upstream launcher's build pipeline used, so re-compressing an
        # unchanged file produces a different blob even though the payload
        # is identical. Decoding and comparing the original payload is the
        # only reliable "did the asset change" check.
        try:
            orig_raw = brotli.decompress(orig_blob)
        except Exception as e:  # pragma: no cover — shouldn't ever happen
            sys.exit(f"  [ERR] brotli decompress failed for {key}: {e}")
        if new_raw == orig_raw:
            skipped_unchanged += 1
            continue

        new_blob = brotli.compress(new_raw, quality=11, mode=brotli.MODE_TEXT
                                   if key.endswith((".js", ".css", ".html",
                                                    ".json", ".svg", ".txt"))
                                   else brotli.MODE_GENERIC)

        modified.append({
            "entry_off": eoff,        # where the phf::Map entry sits in data
            "key": key,
            "orig_val_len": val_len,
            "new_blob": new_blob,
        })
        if verbose:
            print(f"  [modified]    {key:<48s}  {val_len:>9d} -> {len(new_blob):>9d} bytes  "
                  f"(raw {len(new_raw):,})")

    if verbose:
        print(f"[+] modified: {len(modified)}  unchanged: {skipped_unchanged}  "
              f"missing-locally: {skipped_missing}")
    return modified


def build_new_section(modified, new_sect_rva: int):
    """Concatenate every modified blob (8-byte aligned) into one bytestring;
    record where each blob lands so we can rewrite phf entries afterwards."""
    section = bytearray()
    placements = []  # list of (entry_off, new_val_rva, new_val_len)
    for m in modified:
        # Align each blob to 8 bytes — keeps reads aligned, matches Rust's
        # typical alignment for static byte slices.
        while len(section) % 8 != 0:
            section.append(0)
        offset_in_section = len(section)
        section += m["new_blob"]
        placements.append({
            "entry_off":   m["entry_off"],
            "new_val_rva": new_sect_rva + offset_in_section,
            "new_val_len": len(m["new_blob"]),
        })
    return bytes(section), placements


def repack(src_path: Path, assets_dir: Path, dst_path: Path,
           verbose: bool = True) -> None:
    if not src_path.exists():
        sys.exit(f"input EXE not found: {src_path}")
    if not assets_dir.exists():
        sys.exit(f"assets dir not found: {assets_dir}")

    data = bytearray(src_path.read_bytes())
    image_base, sections = parse_pe_sections(bytes(data))
    if verbose:
        print(f"[+] image base: 0x{image_base:X}")

    table_off, count = find_asset_table(bytes(data), image_base, sections)
    if verbose:
        print(f"[+] asset table at file 0x{table_off:X}, {count} entries")

    modified = collect_modified_assets(
        bytes(data), table_off, count, image_base, sections, assets_dir,
        verbose=verbose,
    )

    if not modified:
        if verbose:
            print("[+] no modified assets — copying input → output unchanged")
        dst_path.write_bytes(bytes(data))
        return

    # ────────────────────────────────────────────────────────────────────────
    # Prepare the new .twasset section
    # ────────────────────────────────────────────────────────────────────────
    hdr = read_pe_header_fields(bytes(data))

    # Compute where the new section will live (RVA + file offset)
    last_sect = sections[-1]
    last_name, last_vsize, last_rva, last_fsize, last_foff = last_sect
    new_sect_rva = align(last_rva + last_vsize, hdr["section_align"])
    new_sect_off = align(last_foff + last_fsize, hdr["file_align"])

    section_bytes, placements = build_new_section(modified, new_sect_rva)
    raw_size = align(len(section_bytes), hdr["file_align"])
    # zero-pad to file alignment
    section_bytes_padded = section_bytes + b"\x00" * (raw_size - len(section_bytes))

    if verbose:
        print(f"[+] new section .twasset: VA=0x{image_base + new_sect_rva:X}  "
              f"file=0x{new_sect_off:X}  raw={raw_size}  "
              f"virtual={len(section_bytes)}")

    # ────────────────────────────────────────────────────────────────────────
    # Check there's room in SizeOfHeaders for one more section header (40 B)
    # ────────────────────────────────────────────────────────────────────────
    new_sect_hdr_off = hdr["section_table_off"] + hdr["n_sections"] * 40
    if new_sect_hdr_off + 40 > hdr["size_of_headers"]:
        sys.exit(
            f"No room in PE headers for an extra section header "
            f"(needs 0x{new_sect_hdr_off + 40:X}, have 0x{hdr['size_of_headers']:X})"
        )

    # ────────────────────────────────────────────────────────────────────────
    # 1) Patch every phf::Map entry: rewrite val_ptr (u64 VA) and val_len (u64)
    # ────────────────────────────────────────────────────────────────────────
    for p in placements:
        new_va = image_base + p["new_val_rva"]
        struct.pack_into("<Q", data, p["entry_off"] + 0x10, new_va)
        struct.pack_into("<Q", data, p["entry_off"] + 0x18, p["new_val_len"])

    # ────────────────────────────────────────────────────────────────────────
    # 2) Write the new section header into the section header table
    # ────────────────────────────────────────────────────────────────────────
    sect_hdr = bytearray(40)
    sect_hdr[0:8] = NEW_SECTION_NAME
    struct.pack_into("<I", sect_hdr,  8, len(section_bytes))   # VirtualSize
    struct.pack_into("<I", sect_hdr, 12, new_sect_rva)         # VirtualAddress
    struct.pack_into("<I", sect_hdr, 16, raw_size)             # SizeOfRawData
    struct.pack_into("<I", sect_hdr, 20, new_sect_off)         # PointerToRawData
    # 24..36 = relocs/linenums/counts (all zero)
    struct.pack_into("<I", sect_hdr, 36,
                     SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ)
    data[new_sect_hdr_off:new_sect_hdr_off + 40] = sect_hdr

    # ────────────────────────────────────────────────────────────────────────
    # 3) Bump NumberOfSections + SizeOfImage; clear CheckSum
    # ────────────────────────────────────────────────────────────────────────
    struct.pack_into("<H", data, hdr["off_n_sections"], hdr["n_sections"] + 1)
    new_size_of_image = align(new_sect_rva + len(section_bytes),
                              hdr["section_align"])
    struct.pack_into("<I", data, hdr["off_size_image"], new_size_of_image)
    struct.pack_into("<I", data, hdr["off_checksum"], 0)

    # ────────────────────────────────────────────────────────────────────────
    # 4) Pad raw file up to new_sect_off (file-alignment may leave a gap)
    #    and append the new section data
    # ────────────────────────────────────────────────────────────────────────
    if len(data) < new_sect_off:
        data += b"\x00" * (new_sect_off - len(data))
    elif len(data) > new_sect_off:
        if verbose:
            print(f"[note] trimming {len(data) - new_sect_off} bytes of "
                  f"trailing overlay before append")
        data = data[:new_sect_off]
    data += section_bytes_padded

    dst_path.write_bytes(bytes(data))

    if verbose:
        a = src_path.stat().st_size
        b = dst_path.stat().st_size
        print(f"[+] wrote {dst_path}  ({b:,} bytes; {b-a:+,} vs input)")
        print(f"[+] {len(modified)} asset(s) repointed into .twasset")


def main():
    import argparse
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("input_exe",  type=Path, help="EXE produced by patch.py")
    ap.add_argument("assets_dir", type=Path,
                    help="directory mirroring extract_assets.py output "
                         "(must contain index.html + assets/)")
    ap.add_argument("output_exe", type=Path, help="output EXE path")
    args = ap.parse_args()
    repack(args.input_exe, args.assets_dir, args.output_exe)


if __name__ == "__main__":
    main()
