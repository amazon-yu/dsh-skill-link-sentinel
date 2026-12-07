<#
.SYNOPSIS
  Run dsh-skill-link-sentinel's scanner with a working Python 3.10+.

.DESCRIPTION
  Resolves Python in this order: SKILL_LINK_SENTINEL_PYTHON, `py -3`, `python3`,
  `python`. Forwards every remaining argument to `python -m scanner`.
  Exits with the scanner's own exit code (0 clean / 1 warn / 2 block / 3 error).

.EXAMPLE
  scripts\run.ps1 .
  scripts\run.ps1 --json report.json --fail-on block .\target-skill
#>
[CmdletBinding()]
param(
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]] $Arguments
)

$ErrorActionPreference = 'Stop'
$skillRoot = Split-Path -Parent $PSScriptRoot

function Resolve-Python {
  if ($env:SKILL_LINK_SENTINEL_PYTHON) {
    $candidate = $env:SKILL_LINK_SENTINEL_PYTHON
    if (Test-Path -LiteralPath $candidate) { return @{ File = $candidate; Args = @() } }
    throw "SKILL_LINK_SENTINEL_PYTHON points at '$candidate', which does not exist."
  }

  $launchers = @(
    @{ File = 'py'; Args = @('-3') },
    @{ File = 'python3'; Args = @() },
    @{ File = 'python'; Args = @() }
  )
  foreach ($launcher in $launchers) {
    $command = Get-Command $launcher.File -ErrorAction SilentlyContinue
    if ($null -eq $command) { continue }
    try {
      $probe = & $launcher.File @($launcher.Args + @('-c', 'import sys; print(sys.version_info[0]*100+sys.version_info[1])')) 2>$null
    } catch {
      continue
    }
    $code = [int]($probe | Select-Object -Last 1)
    if ($code -ge 310) { return $launcher }
  }

  throw 'No Python 3.10+ found. Install Python or set SKILL_LINK_SENTINEL_PYTHON to the interpreter path.'
}

$python = Resolve-Python
Push-Location -LiteralPath $skillRoot
try {
  & $python.File @($python.Args + @('-m', 'scanner') + $Arguments)
  exit $LASTEXITCODE
} finally {
  Pop-Location
}
