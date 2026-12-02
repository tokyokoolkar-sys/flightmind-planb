<#
.SYNOPSIS
  Starts the FlightMind viewer window with an Anthropic API key for this session only.

.DESCRIPTION
  Asks for the key with hidden input. The key is set as ANTHROPIC_API_KEY for this PowerShell
  process only, so it is not written to a file or to the registry, and it is gone when the window
  is closed and the shell is closed.

  Usage:
    .\scripts\run-viewer.ps1 [-RunDir <run folder>] [-Exe <path to flightmind-view.exe>]

  Without -RunDir the window opens on its start screen, and you choose a run folder there.
  Without a key the window still opens, and questions answer "ANTHROPIC_API_KEY is not set".
  Pass -NoKey to skip the prompt.
#>
param(
    [string]$RunDir = "",
    [string]$Exe = "$PSScriptRoot\..\target\release\flightmind-view.exe",
    [switch]$NoKey
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $Exe)) {
    throw "flightmind-view.exe not found at $Exe. Build it with: cargo build --release -p flightmind-desktop"
}

if (-not $NoKey) {
    $secure = Read-Host -Prompt "Anthropic API key (input hidden, Enter to skip)" -AsSecureString
    $plain = [System.Net.NetworkCredential]::new("", $secure).Password
    if ($plain) {
        $env:ANTHROPIC_API_KEY = $plain
    }
    $plain = $null
}

$arguments = @()
if ($RunDir) { $arguments += ('"{0}"' -f $RunDir) }

Start-Process -FilePath $Exe -ArgumentList $arguments
Write-Host "Viewer started. The key, if you entered one, lives only in this PowerShell session."
