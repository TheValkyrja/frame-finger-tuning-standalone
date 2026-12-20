[CmdletBinding()]
param([switch]$SkipTests)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'build/windows'
$manifest = Join-Path $root 'tools/framecurl-pc-setup/Cargo.toml'
$keys = @('CARGO_TARGET_DIR','CARGO_ENCODED_RUSTFLAGS','FRAME_PC_DRIVER','FRAME_PC_DAEMON')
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
    rustc --edition 2021 --crate-type cdylib -C opt-level=2 -C panic=abort -C strip=symbols src/curl/pc.rs -o "$env:FRAME_PC_DRIVER"
    Assert-PcDeliveryStep 'FCS2 DLL'
    cargo build --manifest-path $manifest --locked --release --bin framecurl-link-daemon
    Assert-PcDeliveryStep 'FCS2 sidecar'
    if (!$SkipTests) {
        cargo test --manifest-path $manifest --release --locked --features embedded --bin framecurl-pc-setup
        Assert-PcDeliveryStep 'PC setup regression tests'
        cargo clippy --manifest-path $manifest --release --locked --features embedded --all-targets -- -D warnings
        Assert-PcDeliveryStep 'PC setup clippy'
    }
    cargo build --manifest-path $manifest --locked --release --features embedded --bin framecurl-pc-setup
    Assert-PcDeliveryStep 'PC setup'
    $exe = Join-Path $env:CARGO_TARGET_DIR 'release/framecurl-pc-setup.exe'
    $proc = Start-Process -FilePath $exe -ArgumentList '--check' -WindowStyle Hidden -Wait -PassThru
    if ($proc.ExitCode -ne 0) { throw 'PC payload self-check failed' }
    Copy-Item -LiteralPath $exe -Destination (Join-Path $dist 'FrameFingerTuning.exe') -Force
    Write-Output "Built $dist\FrameFingerTuning.exe with the FCS2 driver and sidecar"
} finally {
    Pop-Location
    foreach ($key in $keys) {
        [Environment]::SetEnvironmentVariable($key,$saved[$key],'Process')
    }
}
