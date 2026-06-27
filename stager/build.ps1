# Builds the stager into a raw .twtrdi section blob + offset metadata for patch.py.
#
# Output (in ../build/):
#   stager.bin    — raw .twtrdi section bytes (code + g_cfg placeholder)
#   stager.json   — offsets within stager.bin: tls_callback, g_cfg
#
# Strategy:
#   1. Compile stager.c (which #includes embedded_loader.c) with /GS- /MT and
#      pragmas forcing everything into .twtrdi
#   2. Link as a DLL (we never use it; we just want the linker to lay sections out)
#      with /MAP so we can parse symbol RVAs
#   3. Use pefile to extract the .twtrdi section bytes
#   4. Parse the .map file to find {tls_callback, g_cfg} RVAs, convert to
#      offsets within .twtrdi, dump JSON

$ErrorActionPreference = "Stop"
$here  = Split-Path -Parent $MyInvocation.MyCommand.Path
$build = Resolve-Path (Join-Path $here "..\build")

$vcvars = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found" }

$src    = Join-Path $here "stager.c"
$obj    = Join-Path $build "stager.obj"
$dll    = Join-Path $build "stager.dll"
$map    = Join-Path $build "stager.map"
$binOut = Join-Path $build "stager.bin"
$jsonOut= Join-Path $build "stager.json"

$lines = @(
    "@call ""$vcvars"" 2>NUL"
    "@cd /d ""$here"""
    "@echo === Compiling stager.c ==="
    # /GS- no stack cookies, /Gy COMDAT, /Oi intrinsics so memcpy patterns inline
    # /GR- no RTTI, /EHs-c- no SEH. Want zero-CRT/zero-import output.
    "cl.exe /utf-8 /W3 /O1 /Oi /MT /GS- /Gy /GR- /EHs-c- /nologo /Fo""$obj"" /c stager.c"
    "@if errorlevel 1 echo CL_FAILED && exit /b 2"
    "@echo === Linking stager.dll (just to get .twtrdi assembled + .map) ==="
    # /SECTION:.twtrdi,EWR makes the section writable+executable+readable.
    # /ENTRY:tls_callback sets a valid entry (tls_callback shape matches DllMain).
    # /MERGE:.rdata=.twtrdi /MERGE:.text=.twtrdi pulls any non-pragma'd code/data in.
    # /MAP emits the symbol map we parse in PS.
    # /NODEFAULTLIB avoids CRT pulling in.
    "link.exe ""$obj"" /DLL /NOLOGO /MACHINE:X64 /SUBSYSTEM:WINDOWS /OUT:""$dll"" /MANIFEST:NO /INCREMENTAL:NO /NODEFAULTLIB /ENTRY:entry_stub /MERGE:.twtcod=.twtrdi /MERGE:.twtdat=.twtrdi /SECTION:.twtrdi,ERW /MAP:""$map"" kernel32.lib"
    "@if errorlevel 1 echo LINK_FAILED && exit /b 3"
    "@echo BUILD_OK"
)
$bat = ($lines -join "`r`n") + "`r`n"
$tmp = Join-Path $env:TEMP "stager-build-$([guid]::NewGuid().ToString('N')).bat"
Set-Content -Path $tmp -Value $bat -Encoding ASCII

Push-Location $here
try {
    & cmd.exe /c "`"$tmp`""
    if ($LASTEXITCODE -ne 0) { throw "Build failed exit=$LASTEXITCODE" }
} finally {
    Pop-Location
    Remove-Item $tmp -ErrorAction SilentlyContinue
}

# Now extract .twtrdi bytes + parse map via Python
$py = @"
import json, struct, re, sys
from pathlib import Path
import pefile

dll = r'$dll'
mp  = r'$map'
bin_out = r'$binOut'
json_out = r'$jsonOut'

pe = pefile.PE(dll, fast_load=False)

# Find the .twtrdi section
twtrdi = None
for s in pe.sections:
    if s.Name.rstrip(b'\x00') == b'.twtrdi':
        twtrdi = s
        break
if twtrdi is None:
    print('ERROR: .twtrdi section not found')
    sys.exit(2)
print(f'.twtrdi: VA=0x{twtrdi.VirtualAddress:08X} VSize={twtrdi.Misc_VirtualSize} RawSize={twtrdi.SizeOfRawData}')

# Write the raw section bytes (in-memory section data, which is what we'll splat into turtle-wow.exe)
section_bytes = twtrdi.get_data()
# Trim trailing zero-padding beyond VirtualSize so we don't ship zeros pointlessly
section_bytes = section_bytes[:twtrdi.Misc_VirtualSize]
Path(bin_out).write_bytes(section_bytes)
print(f'stager.bin: {len(section_bytes)} bytes')

# Parse MAP to find tls_callback + g_cfg RVAs
# MSVC MAP format:
#   Address         Publics by Value              Rva+Base               Lib:Object
#   0001:00000000   ?tls_callback@@...            0000000180001000 f     stager.obj
# We look for the unmangled names tls_callback and g_cfg.
txt = Path(mp).read_text(encoding='utf-8', errors='replace')
def find_rva(name):
    # MSVC may decorate __stdcall with _ prefix; sometimes the name appears as is.
    pat = re.compile(r'(\S+:\S+)\s+(\S*' + re.escape(name) + r'\S*)\s+([0-9A-Fa-f]+)')
    m = pat.search(txt)
    if not m:
        return None
    addr = int(m.group(3), 16)
    return addr  # RVA+Base
print('Searching map for symbols...')
for nm in ['entry_stub', 'g_cfg', 'worker', 'LoadEmbeddedDll']:
    a = find_rva(nm)
    if a is not None:
        print(f'  {nm:<25} = 0x{a:016X}')

base = pe.OPTIONAL_HEADER.ImageBase
ent_rva  = (find_rva('entry_stub') or 0) - base
gcfg_rva = (find_rva('g_cfg')      or 0) - base

# Convert RVAs to offsets WITHIN .twtrdi (because section_bytes starts at twtrdi.VirtualAddress)
ent_off  = ent_rva  - twtrdi.VirtualAddress
gcfg_off = gcfg_rva - twtrdi.VirtualAddress

if ent_off < 0 or ent_off >= len(section_bytes):
    print(f'ERROR: entry_stub RVA 0x{ent_rva:X} not inside .twtrdi (off={ent_off})')
    sys.exit(3)
if gcfg_off < 0 or gcfg_off >= len(section_bytes):
    print(f'ERROR: g_cfg RVA 0x{gcfg_rva:X} not inside .twtrdi (off={gcfg_off})')
    sys.exit(3)

# Verify g_cfg magic bytes at gcfg_off
magic = section_bytes[gcfg_off:gcfg_off+8]
if magic != b'\xef\xbe\xad\xde\xce\xfa\xed\xfe':
    print(f'ERROR: magic mismatch at g_cfg offset 0x{gcfg_off:X}: got {magic.hex()}')
    sys.exit(4)
print(f'  magic verified at g_cfg offset 0x{gcfg_off:X}')

info = {
    'section_size': len(section_bytes),
    'entry_stub_offset': ent_off,
    'g_cfg_offset': gcfg_off,
}
Path(json_out).write_text(json.dumps(info, indent=2), encoding='utf-8')
print('stager.json:')
print(json.dumps(info, indent=2))
"@
$pyFile = Join-Path $env:TEMP "stager-extract-$([guid]::NewGuid().ToString('N')).py"
Set-Content -Path $pyFile -Value $py -Encoding UTF8
python $pyFile
$pyExit = $LASTEXITCODE
Remove-Item $pyFile -ErrorAction SilentlyContinue
if ($pyExit -ne 0) { throw "extraction failed exit=$pyExit" }

Write-Host ""
Write-Host "OK:"
foreach ($f in @($binOut, $jsonOut, $map)) {
    if (Test-Path $f) {
        $sz = (Get-Item $f).Length
        Write-Host ("  {0,-30} {1,10:N0} B" -f (Split-Path -Leaf $f), $sz)
    }
}
