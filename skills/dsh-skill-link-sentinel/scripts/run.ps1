<#
.SYNOPSIS
  Run dsh-skill-link-sentinel's scanner with a working Python 3.10+.

.DESCRIPTION
  Resolves Python in this order: SKILL_LINK_SENTINEL_PYTHON, `py -3`, `python3`,
  `python`. Delegates to `scripts\run.py` without changing the caller's working
  directory so relative scan roots (`.`, `.\target`) and `--json out.json`
  resolve against the caller's cwd.
  Exits with the scanner's own exit code (0 clean / 1 warn / 2 block / 3 error).

.EXAMPLE
  scripts\run.ps1 .
  scripts\run.ps1 --json report.json --fail-on block .\target-skill
#>
$ErrorActionPreference = 'Stop'
$runPy = Join-Path $PSScriptRoot 'run.py'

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
& $python.File @($python.Args + @($runPy) + $args)
exit $LASTEXITCODE
