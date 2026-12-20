[CmdletBinding()]
param([switch]$SkipTests, [string]$PlatformToolsZip, [switch]$NoBundledAdb)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'build/windows'
$manifest = Join-Path $root 'tools/framecurl-pc-setup/Cargo.toml'
$keys = @('CARGO_TARGET_DIR','CARGO_ENCODED_RUSTFLAGS','FRAME_PC_DRIVER','FRAME_PC_DAEMON','FRAME_PC_ADB')
$saved = @{}
foreach ($key in $keys) { $saved[$key] = [Environment]::GetEnvironmentVariable($key,'Process') }
function Assert-PcDeliveryStep([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step failed (exit $LASTEXITCODE)" }
}
Push-Location -LiteralPath $root
try {
    foreach ($src in @('src/curl/pc_job.rs','crates/frame-pc-cleanup','crates/framecurl-link-daemon','crates/frame-adb-bridge')) {
        if (!(Test-Path -LiteralPath $src)) { throw "Missing standalone prerequisite $src. Include A2 and A4/A6 before packaging." }
    }
    New-Item -ItemType Directory -Force -Path $dist | Out-Null
    $env:CARGO_TARGET_DIR = Join-Path $dist 'setup-target'
    $env:CARGO_ENCODED_RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=builder" + [char]31 + "--remap-path-prefix=$root=Source"
    $env:FRAME_PC_DRIVER = Join-Path $dist 'driver_framecurl_link.dll'
    $env:FRAME_PC_DAEMON = Join-Path $env:CARGO_TARGET_DIR 'release/framecurl-link-daemon.exe'

    $features = 'embedded'
    if (!$NoBundledAdb) {
        $ptRoot = Join-Path $root 'build/platform-tools'
        $zipPath = if ($PlatformToolsZip) {
            (Resolve-Path -LiteralPath $PlatformToolsZip).Path
        } else {
            Join-Path $ptRoot 'platform-tools-latest-windows.zip'
        }
        if (!(Test-Path -LiteralPath $zipPath)) {
            New-Item -ItemType Directory -Force -Path $ptRoot | Out-Null
            Write-Output 'Downloading official Google Android Platform-Tools for bundled ADB...'
            Invoke-WebRequest -Uri 'https://dl.google.com/android/repository/platform-tools-latest-windows.zip' -OutFile $zipPath -UseBasicParsing
        }
        $ptExtract = Join-Path $ptRoot 'stage-extract'
        $ptMinimal = Join-Path $ptRoot 'stage-minimal'
        if (Test-Path -LiteralPath $ptExtract) { Remove-Item -Recurse -Force -LiteralPath $ptExtract }
        if (Test-Path -LiteralPath $ptMinimal) { Remove-Item -Recurse -Force -LiteralPath $ptMinimal }
        Expand-Archive -LiteralPath $zipPath -DestinationPath $ptExtract -Force
        New-Item -ItemType Directory -Force -Path $ptMinimal | Out-Null
        $srcPt = Join-Path $ptExtract 'platform-tools'
        foreach ($req in @('adb.exe','AdbWinApi.dll','AdbWinUsbApi.dll')) {
            $p = Join-Path $srcPt $req
            if (!(Test-Path -LiteralPath $p -PathType Leaf)) { throw "Missing $req in Platform-Tools archive" }
            Copy-Item -LiteralPath $p -Destination $ptMinimal -Force
        }
        $notice = Join-Path $srcPt 'NOTICE.txt'
        if (Test-Path -LiteralPath $notice -PathType Leaf) {
            Copy-Item -LiteralPath $notice -Destination $ptMinimal -Force
        }
        & (Join-Path $ptMinimal 'adb.exe') version | Out-Null
        Assert-PcDeliveryStep 'Bundled ADB self-test'
        $adbArchive = Join-Path $dist 'adb-bundle.tar.gz'
        if (Test-Path -LiteralPath $adbArchive) { Remove-Item -Force -LiteralPath $adbArchive }
        $bundleFiles = Get-ChildItem -LiteralPath $ptMinimal -File | Select-Object -ExpandProperty Name
        tar.exe -czf $adbArchive -C $ptMinimal @bundleFiles
        Assert-PcDeliveryStep 'Pack bundled ADB archive'
        $env:FRAME_PC_ADB = $adbArchive
        $features = 'embedded,embedded-adb'
    }

    rustc --edition 2021 --crate-type cdylib -C opt-level=2 -C panic=abort -C strip=symbols src/curl/pc.rs -o "$env:FRAME_PC_DRIVER"
    Assert-PcDeliveryStep 'FCS2 DLL'
    cargo build --manifest-path $manifest --locked --release --bin framecurl-link-daemon
    Assert-PcDeliveryStep 'FCS2 sidecar'
    if (!$SkipTests) {
        cargo test --manifest-path $manifest --release --locked --features $features --bin framecurl-pc-setup
        Assert-PcDeliveryStep 'PC setup regression tests'
        cargo clippy --manifest-path $manifest --release --locked --features $features --all-targets -- -D warnings
        Assert-PcDeliveryStep 'PC setup clippy'
    }
    cargo build --manifest-path $manifest --locked --release --features $features --bin framecurl-pc-setup
    Assert-PcDeliveryStep 'PC setup'
    $exe = Join-Path $env:CARGO_TARGET_DIR 'release/framecurl-pc-setup.exe'
    $proc = Start-Process -FilePath $exe -ArgumentList '--check' -WindowStyle Hidden -Wait -PassThru
    if ($proc.ExitCode -ne 0) { throw 'PC payload self-check failed' }
    Copy-Item -LiteralPath $exe -Destination (Join-Path $dist 'FrameFingerTuning.exe') -Force
    Write-Output "Built $dist\FrameFingerTuning.exe with the FCS2 driver, sidecar, and bundled ADB ($features)"
} finally {
    Pop-Location
    foreach ($key in $keys) {
        [Environment]::SetEnvironmentVariable($key,$saved[$key],'Process')
    }
}
