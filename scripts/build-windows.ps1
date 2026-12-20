[CmdletBinding()]
param([string]$HeadsetPackage, [switch]$SkipTests, [switch]$Legacy)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'build/windows'
if (!$Legacy) {
    if ($HeadsetPackage) { throw 'Standalone setup accepts signed headset bundles at deployment time. Use -Legacy only with the pre-FCS2 driver.' }
    & (Join-Path $PSScriptRoot 'build-pc-setup.ps1') -SkipTests:$SkipTests
    return
}
if (Test-Path -LiteralPath (Join-Path $root 'src/curl/pc_job.rs')) { throw 'FrameCurlAuto is incompatible with FCS2.' }
$features = 'embedded-pc-payload'
if ($HeadsetPackage) {
    $package = (Resolve-Path -LiteralPath $HeadsetPackage).Path
    if (-not (Test-Path -LiteralPath $package -PathType Leaf)) { throw 'Missing headset archive.' }
    $features += ',embedded-headset-bundle'
}
$keys = @('CARGO_TARGET_DIR','CARGO_ENCODED_RUSTFLAGS','RUSTFLAGS','FRAME_BUNDLE','FRAME_SHA','FRAME_RELEASE','FRAME_PC_DRIVER','FRAME_AUTO')
$saved = @{}
foreach ($key in $keys) { $saved[$key] = [Environment]::GetEnvironmentVariable($key,'Process') }
function Confirm-FrameBuildStep([string]$Name) {
    if ($LASTEXITCODE -ne 0) { throw "$Name failed (exit $LASTEXITCODE)" }
}
Push-Location -LiteralPath $root
try {
    New-Item -ItemType Directory -Force -Path $dist | Out-Null
    $env:CARGO_TARGET_DIR = Join-Path $dist 'target'
    $env:CARGO_ENCODED_RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=builder" + [char]31 + "--remap-path-prefix=$root=Source"
    if ($HeadsetPackage) {
        $env:FRAME_BUNDLE = $package
        $env:FRAME_SHA = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash.ToLowerInvariant()
        # The headset selects a generation by the hash of the sorted ASCII payload manifest.
        $payload = tar.exe -xOf $package payload.json
        Confirm-FrameBuildStep 'Read headset release manifest'
        if (-not $payload -or $payload -is [array]) { throw 'Invalid headset release manifest' }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $env:FRAME_RELEASE = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($payload))).Replace('-', '').ToLowerInvariant()
        } finally { $sha.Dispose() }
    }
    $env:FRAME_PC_DRIVER = Join-Path $dist 'driver_framecurl_link.dll'
    $env:FRAME_AUTO = Join-Path $env:CARGO_TARGET_DIR 'release/FrameCurlAuto.exe'
    rustc --edition 2021 --crate-type cdylib -C opt-level=2 -C panic=abort -C strip=symbols src/curl/pc.rs -o "$env:FRAME_PC_DRIVER"
    Confirm-FrameBuildStep 'PC driver'
    cargo build --locked --release --bin FrameCurlAuto
    Confirm-FrameBuildStep 'Automatic relay'
    # Only the foreground app needs an Explorer icon. Do not change the receiver or driver.
    $rc = (Get-Command rc.exe -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if (-not $rc) {
        $kits = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -ErrorAction SilentlyContinue).KitsRoot10
        if (-not $kits) { $kits = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10' }
        $rc = Get-ChildItem -Path (Join-Path $kits 'bin\*\x64\rc.exe') -File -ErrorAction SilentlyContinue |
            Sort-Object { [version]$_.Directory.Parent.Name } -Descending |
            Select-Object -First 1 -ExpandProperty FullName
    }
    $res = Join-Path $dist 'FrameFingerTuning.res'
    if ((rustc -vV) -match '^host: .*windows-gnu$') {
        $res = Join-Path $dist 'FrameFingerTuning.o'
        windres.exe -i assets/app.rc -O coff -o $res
    } elseif ($rc) {
        & $rc /nologo /fo $res assets/app.rc
    } else { throw 'Windows SDK resource compiler (rc.exe) not found.' }
    Confirm-FrameBuildStep 'Windows icon'
    cargo rustc --features $features --locked --release --bin FrameFingerTuning -- -C "link-arg=$res"
    Confirm-FrameBuildStep 'Launcher'
    if (-not $SkipTests) {
        cargo test --features $features --locked --release -p frame-finger-auto -p frame-protocol
        Confirm-FrameBuildStep 'Cargo tests'
        $test = Join-Path $dist 'curl-tests.exe'
        rustc --edition 2021 --test src/curl/lib.rs -o "$test"
        Confirm-FrameBuildStep 'Skeleton test build'
        & $test
        Confirm-FrameBuildStep 'Skeleton tests'
        $pcTest = Join-Path $dist 'pc-driver-tests.exe'
        rustc --edition 2021 --test src/curl/pc.rs -o "$pcTest"
        Confirm-FrameBuildStep 'PC driver test build'
        & $pcTest
        Confirm-FrameBuildStep 'PC driver tests'
    }
    $launcher = Join-Path $dist 'FrameFingerTuning.exe'
    Copy-Item -LiteralPath (Join-Path $env:CARGO_TARGET_DIR 'release/FrameFingerTuning.exe') -Destination $launcher -Force
    if ($HeadsetPackage) {
        # PowerShell can return early for Windows GUI executables. Read and wait explicitly.
        $info = [System.Diagnostics.ProcessStartInfo]::new($launcher, '--check')
        $info.UseShellExecute = $false
        $info.RedirectStandardOutput = $true
        $info.CreateNoWindow = $true
        $process = [System.Diagnostics.Process]::Start($info)
        try {
            $check = $process.StandardOutput.ReadToEnd().Trim()
            $process.WaitForExit()
            if ($process.ExitCode -ne 0) { throw 'Launcher self-check failed.' }
        } finally { $process.Dispose() }
        if ($check -ne "$((Get-Item -LiteralPath $package).Length) bytes   SHA256 $env:FRAME_SHA") { throw 'Embedded archive metadata mismatch.' }
        Write-Output "Verified $check"
    }
    Write-Output "Built $launcher"
} finally {
    Pop-Location
    foreach ($key in $keys) {
        if ($null -eq $saved[$key]) { Remove-Item -LiteralPath "Env:$key" -ErrorAction SilentlyContinue }
        else { [Environment]::SetEnvironmentVariable($key,$saved[$key],'Process') }
    }
}
