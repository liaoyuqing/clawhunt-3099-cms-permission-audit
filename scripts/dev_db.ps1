# Provision the development database and load the test DSNs into this session.
# Every credential comes from the environment; a missing variable aborts the run.
$ErrorActionPreference = 'Stop'

foreach ($name in 'DEV_DB_HOST','DEV_DB_PORT','DEV_DB_NAME','DEV_DB_OWNER','DEV_DB_OWNER_SECRET','DEV_DB_APP_ROLE','DEV_DB_APP_SECRET') {
    if (-not (Test-Path ("env:" + $name)) -or -not (Get-Item ("env:" + $name)).Value) {
        Write-Error ($name + ' is required: export it before running this script')
        exit 2
    }
}

Set-Location (Split-Path -Parent $PSScriptRoot)
$python = if ($env:PYTHON) { $env:PYTHON } else { 'python' }
& $python -m scripts.dev_db --env-file .env.test
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Get-Content .env.test | ForEach-Object {
    if ($_ -match '^([A-Z0-9_]+)=(.*)$') { Set-Item -Path ('env:' + $matches[1]) -Value $matches[2] }
}
Write-Host 'exported SITE_TEST_ADMIN_DB_URL / SITE_TEST_DB_URL / SITE_IP_HASH_KEY / IAM_STUB_SECRET into this session'
