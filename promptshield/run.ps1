param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("setup", "train", "api", "dashboard", "eval", "test")]
    [string]$Task
)

$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    & python scripts/manage.py $Task
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
