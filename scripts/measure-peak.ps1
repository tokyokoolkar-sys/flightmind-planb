<#
.SYNOPSIS
Runs a program and reports its exit code, elapsed time and peak memory.

.DESCRIPTION
Starts the program with Start-Process and samples its PeakWorkingSet64 and PeakPagedMemorySize64
every 100 ms until it exits. Prints one line:
exit=<code> elapsed_s=<s> peak_working_set_mb=<x> peak_paged_mb=<y>

.PARAMETER Exe
Program to run, a path or a name on PATH.

.PARAMETER ArgList
Arguments passed to the program, in order.

.EXAMPLE
.\scripts\measure-peak.ps1 -Exe pwsh -ArgList @('-NoProfile','-Command','Start-Sleep 1')
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$Exe,

    [string[]]$ArgList = @()
)

$ErrorActionPreference = 'Stop'

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$process = Start-Process -FilePath $Exe -ArgumentList $ArgList -PassThru -NoNewWindow

# Reading Handle once makes .NET keep the exit code after the process ends.
$null = $process.Handle

$peakWorkingSet = [int64]0
$peakPaged = [int64]0
while (-not $process.HasExited) {
    $process.Refresh()
    $peakWorkingSet = [Math]::Max($peakWorkingSet, $process.PeakWorkingSet64)
    $peakPaged = [Math]::Max($peakPaged, $process.PeakPagedMemorySize64)
    Start-Sleep -Milliseconds 100
}
$process.WaitForExit()
$stopwatch.Stop()

$exitCode = $process.ExitCode
$elapsed = [Math]::Round($stopwatch.Elapsed.TotalSeconds, 2)
$workingMb = [Math]::Round($peakWorkingSet / 1MB, 1)
$pagedMb = [Math]::Round($peakPaged / 1MB, 1)

Write-Output "exit=$exitCode elapsed_s=$elapsed peak_working_set_mb=$workingMb peak_paged_mb=$pagedMb"
