<#
.SYNOPSIS
  SurakshaAI v0.3.0 - Windows install/build helper.

.DESCRIPTION
  In order:
    1. Checks winget and (with each command echoed first) installs build
       prerequisites: Rust (rustup), Node.js LTS, and the Microsoft C++
       Build Tools workload note. WebView2 ships with Windows 10/11 in most
       cases; the script checks for it and prints guidance if missing.
    2. Verifies cargo + npm are on PATH (guidance if a new shell is needed).
    3. Runs frontend + Rust tests, then the Tauri bundle (NSIS/MSI per
       src-tauri/tauri.windows.conf.json) unless -NoBundle is given.

  Honest limits:
    - Keep Microsoft Defender Antivirus and Windows Defender Firewall ON;
      SurakshaAI is a companion layer and never disables Defender.
    - An unsigned installer will trigger SmartScreen warnings; code signing
      needs your own certificate and is not done by this script.
    - Android is companion-only; there is no Android build here.

.PARAMETER Help
  Show usage and exit.
.PARAMETER NoBundle
  Install deps and run tests/build checks, skip the Tauri bundle.
.PARAMETER SkipWinget
  Skip winget dependency installation (deps already present).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\install-windows.ps1 -Help
#>
[CmdletBinding()]
param(
    [switch]$Help,
    [switch]$NoBundle,
    [switch]$SkipWinget
)

$ErrorActionPreference = 'Stop'

if ($Help) {
    Write-Host "Usage: scripts\install-windows.ps1 [-Help] [-NoBundle] [-SkipWinget]"
    Write-Host "  -Help        Show this help and exit."
    Write-Host "  -NoBundle    Install deps and run tests, skip Tauri bundle."
    Write-Host "  -SkipWinget  Skip winget dependency installation."
    Write-Host "Run from the repository root. winget may prompt for elevation;"
    Write-Host "every winget command is printed before it runs."
    exit 0
}

Set-Location (Join-Path $PSScriptRoot '..')

function Invoke-Checked {
    param([string]$Why, [string]$File, [string[]]$Arguments)
    Write-Host "About to run (why: $Why):"
    Write-Host "  $File $($Arguments -join ' ')"
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$File exited with code $LASTEXITCODE"
    }
}

# --- 1. winget prerequisites ------------------------------------------------
if (-not $SkipWinget) {
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Invoke-Checked 'Rust toolchain manager (cargo/rustc)' 'winget' @(
            'install', '--id', 'Rustlang.Rustup', '-e',
            '--accept-source-agreements', '--accept-package-agreements')
        Invoke-Checked 'Node.js LTS (npm for the frontend/Tauri CLI)' 'winget' @(
            'install', '--id', 'OpenJS.NodeJS.LTS', '-e',
            '--accept-source-agreements', '--accept-package-agreements')
        Write-Host "Note: the MSVC C++ build tools are also required. If the Rust"
        Write-Host "build fails with a linker error, install 'Desktop development"
        Write-Host "with C++' from Visual Studio Build Tools:"
        Write-Host "  winget install --id Microsoft.VisualStudio.2022.BuildTools -e"
        Write-Host "then select that workload in the installer."
    } else {
        Write-Warning "winget not found (older Windows 10?). Install manually:"
        Write-Warning "  Rust: https://rustup.rs   Node 20+: https://nodejs.org"
        Write-Warning "  MSVC: Visual Studio Build Tools, 'Desktop development with C++'"
        Write-Warning "Then re-run with -SkipWinget."
    }
} else {
    Write-Host "Skipping winget step (-SkipWinget)."
}

# WebView2 runtime: present on most Windows 10/11 installs; check registry.
$webview2 = Get-ItemProperty `
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}' `
    -ErrorAction SilentlyContinue
if ($webview2) {
    Write-Host "WebView2 runtime: $($webview2.pv)"
} else {
    Write-Warning "WebView2 runtime not detected. The NSIS/MSI bundle is"
    Write-Warning "configured to download the WebView2 bootstrapper at install"
    Write-Warning "time (tauri.windows.conf.json), or install it from"
    Write-Warning "https://developer.microsoft.com/microsoft-edge/webview2/"
}

# --- 2. Toolchain checks -----------------------------------------------------
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "cargo not found. Install Rust via https://rustup.rs, open a NEW PowerShell window, then re-run."
}
Write-Host "Rust: $(cargo --version)"
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    throw "npm not found. Install Node 20+ from https://nodejs.org, open a NEW PowerShell window, then re-run."
}
Write-Host "Node: $(node --version), npm: $(npm --version)"

# --- 3. Build + test, then bundle -------------------------------------------
Write-Host "Installing frontend dependencies (npm ci)..."
Invoke-Checked 'frontend dependencies' 'npm' @('ci')
Write-Host "Running frontend tests..."
Invoke-Checked 'frontend test suite' 'npm' @('test')
Write-Host "Running Rust workspace tests (core crates; no privileged commands)..."
Invoke-Checked 'Rust core-crate tests' 'cargo' @('test', '--workspace')

if ($NoBundle) {
    Write-Host "Skipping Tauri bundle (-NoBundle). Build it with: npm run tauri build"
} else {
    Write-Host "Building Tauri bundle (NSIS/MSI; see tauri.windows.conf.json)..."
    Invoke-Checked 'Tauri NSIS/MSI bundle' 'npm' @('run', 'tauri', 'build')
    Write-Host "Bundles are under src-tauri\target\release\bundle\"
    Write-Host "Reminder: unsigned installers trigger SmartScreen; sign with"
    Write-Host "your own code-signing certificate before public release."
}
Write-Host "Done. Keep Microsoft Defender and Windows Defender Firewall ON."
