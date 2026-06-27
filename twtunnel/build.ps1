# Builds the three artifacts that live in twtunnel/:
#   twtunnel.dll  — the tunnel itself (DllMain spawns tunnel thread)
#   test_rdi.exe  — standalone validator for embedded_loader.c
#   (stager.obj   — added in a later step; reflective injection bootstrap)
#
# Output: ../build/{twtunnel.dll, test_rdi.exe}

[CmdletBinding()]
param(
    [string]$VpsHost   = "194.29.186.208",
    [string]$VpsPort   = "443",
    [string]$Sni       = "wow.local",
    [int]   $LocalPort = 3724,
    [string]$CertPin   = "",
    [switch]$SkipTest  # skip test_rdi.exe build
)

$ErrorActionPreference = "Stop"
$here  = Split-Path -Parent $MyInvocation.MyCommand.Path
$build = Resolve-Path (Join-Path $here "..\build")

$vcvars = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
foreach ($p in @(
    "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
    "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
)) {
    if (Test-Path $p) { $vcvars = $p; break }
}
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found" }

$defines = @(
    "/DVPS_HOST=\""$VpsHost\""",
    "/DVPS_PORT=\""$VpsPort\""",
    "/DSNI_NAME=\""$Sni\""",
    "/DDEFAULT_LOCAL_PORT=$LocalPort"
)
if ($CertPin -ne "")    { $defines += "/DCERT_SHA256_HEX=\""$CertPin\""" }
if ($ServerUrl -ne "")  { $defines += "/DSERVER_URL=\""$ServerUrl\""" }

$dllOut = Join-Path $build "twtunnel.dll"
$dllObj = Join-Path $build "twtunnel.obj"
$testExe = Join-Path $build "test_rdi.exe"

$lines = @(
    "@call ""$vcvars"" 2>NUL"
    "@cd /d ""$here"""
    "@echo === Compiling twtunnel.dll ==="
    "cl.exe /utf-8 /W3 /O1 /MT /GS- /Gy /nologo $($defines -join ' ') /Fo""$dllObj"" /c twtunnel.c"
    "@if errorlevel 1 echo CL_DLL_FAILED && exit /b 2"
    "link.exe ""$dllObj"" /DLL /NOLOGO /MACHINE:X64 /SUBSYSTEM:WINDOWS /OUT:""$dllOut"" /MANIFEST:NO /INCREMENTAL:NO ws2_32.lib secur32.lib crypt32.lib kernel32.lib advapi32.lib"
    "@if errorlevel 1 echo LINK_DLL_FAILED && exit /b 3"
)
if (-not $SkipTest) {
    $lines += @(
        "@echo === Compiling test_rdi.exe ==="
        "cl.exe /utf-8 /W3 /O1 /MT /GS- /Gy /nologo /Fe""$testExe"" test_rdi.c embedded_loader.c /link /SUBSYSTEM:CONSOLE /NOLOGO ws2_32.lib kernel32.lib"
        "@if errorlevel 1 echo CL_TEST_FAILED && exit /b 4"
    )
}
$lines += "@echo BUILD_OK"
$bat = ($lines -join "`r`n") + "`r`n"

$tmpBat = Join-Path $env:TEMP "twtunnel-build-$([guid]::NewGuid().ToString('N')).bat"
Set-Content -Path $tmpBat -Value $bat -Encoding ASCII

Write-Host "Building artifacts ..."
Write-Host "  VPS=${VpsHost}:${VpsPort}  SNI=$Sni  LocalPort=$LocalPort  Pin=$($CertPin -ne '')"
Push-Location $here
try {
    & cmd.exe /c "`"$tmpBat`""
    if ($LASTEXITCODE -ne 0) { throw "Build failed (exit=$LASTEXITCODE)" }
} finally {
    Pop-Location
    Remove-Item $tmpBat -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Built:"
foreach ($f in @($dllOut, $testExe)) {
    if (Test-Path $f) {
        $sz = (Get-Item $f).Length
        Write-Host ("  {0,-30}  {1,12:N0} B" -f (Split-Path -Leaf $f), $sz)
    }
}
