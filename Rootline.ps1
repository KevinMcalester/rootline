<#
.SYNOPSIS
Investigate a local evidence capture using Rootline.
.DESCRIPTION
Runs Python 3.11 or later. Without a path, starts the interactive console.
.PARAMETER Capture
XML, EVTX, SSH log or journal JSON lines.
.PARAMETER Report
New standalone HTML path. Existing files are protected.
.PARAMETER Event
One-based source ordinal. Automatic selection is used if omitted.
.PARAMETER Manual
Display the full guide.
.EXAMPLE
.\Rootline.ps1 -Capture .\windows.xml -Event 4 -Report .\case.html
.EXAMPLE
.\Rootline.ps1 -Manual
#>
[CmdletBinding()]
param([string]$Capture,[string]$Report,[ValidateRange(1,2147483647)][int]$Event,[switch]$Manual)
$cli = Join-Path $PSScriptRoot 'rootline.py'
if ($Manual) { & py -3 $cli --manual; return }
if (!$Capture) {
    if ($Report -or $Event) { throw 'Specify -Capture first.' }
    & py -3 $cli --console
    return
}
$options = @((Resolve-Path -LiteralPath $Capture -ErrorAction Stop).ProviderPath)
if ($Event) { $options += @('--event', "$Event") } else { $options += '--auto' }
if ($Report) { $options += @('--html', $Report) }
& py -3 $cli @options
if ($LASTEXITCODE -ne 0) { throw "Rootline returned $LASTEXITCODE" }
