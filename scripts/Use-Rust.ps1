# Dot-source this script to use the local toolchain in the original Codex workspace.
# In other checkouts, use Rust on PATH.
$localWork = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../../work'))
$localCargo = Join-Path $localWork 'cargo'
$localRustup = Join-Path $localWork 'rustup'
if ((Test-Path -LiteralPath (Join-Path $localCargo 'bin/cargo.exe')) -and
    (Test-Path -LiteralPath (Join-Path $localRustup 'settings.toml'))) {
    $env:CARGO_HOME = $localCargo
    $env:RUSTUP_HOME = $localRustup
    $env:CARGO_TARGET_DIR = Join-Path $localWork 'target'
    $bin = Join-Path $localCargo 'bin'
    if (($env:PATH -split ';') -notcontains $bin) { $env:PATH = "$bin;$env:PATH" }
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw 'Install stable Rust including Cargo, rustfmt and Clippy, then reopen PowerShell.'
}
