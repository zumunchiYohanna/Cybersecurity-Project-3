param(
    [switch]$InstallDependencies,
    [switch]$MigrateOnly,
    [switch]$PromoteAdmin
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    if (-not $InstallDependencies) {
        throw "Create .venv with Python 3.14 or rerun with -InstallDependencies."
    }
    & py -3.14 -m venv .venv
    if ($LASTEXITCODE -ne 0) {
        throw "Could not create the Python 3.14 virtual environment."
    }
}

$pythonVersion = & $python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ($LASTEXITCODE -ne 0 -or $pythonVersion -ne "3.14") {
    throw "ThreatLens Online local development requires Python 3.14 in .venv."
}

if ($InstallDependencies) {
    & $python -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) {
        throw "Could not upgrade pip."
    }
    & $python -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) {
        throw "Could not install project requirements."
    }
}

$env:PYTHONPATH = Join-Path $root "src"
$env:THREATLENS_ONLINE_ENV = "development"
$env:FLASK_ENV = ""
$env:RENDER = ""
$env:VERCEL = ""
$env:DATABASE_URL = ""
$env:THREATLENS_ONLINE_SECRET_KEY = ""
$env:THREATLENS_ONLINE_PUBLIC_URL = "http://127.0.0.1:5001"
$env:THREATLENS_ONLINE_SQLITE_PATH = Join-Path $root "data\threatlens_online.sqlite3"
$env:THREATLENS_ONLINE_SMTP_HOST = "127.0.0.1"
$env:THREATLENS_ONLINE_SMTP_PORT = "1025"
$env:THREATLENS_ONLINE_SMTP_TLS_MODE = "none"
$env:THREATLENS_ONLINE_SMTP_USERNAME = ""
$env:THREATLENS_ONLINE_SMTP_PASSWORD = ""
$env:THREATLENS_ONLINE_SMTP_SENDER = "noreply@localhost"

if ($PromoteAdmin) {
    & $python -m flask --app threatlens_online.app:create_app promote-admin
    exit $LASTEXITCODE
}

& $python -m alembic -c alembic-online.ini upgrade head
if ($LASTEXITCODE -ne 0) {
    throw "ThreatLens Online database migration failed."
}
if ($MigrateOnly) {
    exit 0
}

& $python -m threatlens_online
exit $LASTEXITCODE
