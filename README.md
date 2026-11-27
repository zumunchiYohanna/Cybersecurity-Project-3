# ThreatLens

ThreatLens is a cybersecurity assessment project with two separate applications:

1. **ThreatLens Local** is an educational CLI and local Flask interface for explicitly authorized assessments of allowlisted loopback targets.
2. **ThreatLens Online** is an account-based application for saved assessment records and manually entered observations. It does not perform online scans.

Repository: [github.com/zumunchiYohanna/Cybersecurity-Project-3](https://github.com/zumunchiYohanna/Cybersecurity-Project-3)

## ThreatLens Local

The original Python assessment engine supports bounded TCP checks and selected HTTP/HTTPS security observations for targets configured in local project files. It classifies TCP connection results as open, closed, or filtered/unknown and provides likely service labels based on conventional ports. Web observations cover selected response headers, redirects, TLS verification, and cookie attributes. It saves results in `data/cybersecurity_assessment.db` and can produce JSON and escaped HTML reports.

The engine is restricted to loopback addresses (`127.0.0.0/8` and `::1`) and project-approved targets, methods, and ports. It validates scope and requires explicit confirmation before an assessment. It is not intended for public, university, or third-party systems. Results are limited observations, not proof of vulnerability or overall security.

### Run locally on Windows

Use Python 3.14 for the Online launcher. The original Local application supports Python 3.12 or newer.

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Create local configuration files from the examples if they do not already exist:

```powershell
if (-not (Test-Path config\app_settings.json)) {
    Copy-Item config\app_settings.example.json config\app_settings.json
}
if (-not (Test-Path config\approved_targets.json)) {
    Copy-Item config\approved_targets.example.json config\approved_targets.json
}
```

Use the CLI:

```powershell
.\.venv\Scripts\python.exe -m src.cyber_assessment --help
.\.venv\Scripts\python.exe -m src.cyber_assessment localhost
```

Review the displayed target, resolved addresses, methods, ports, and restrictions. Type `yes` only when authorized and the displayed scope is correct. The CLI has `--tcp-only` and `--web-only` options.

To run the local Flask interface, use `.\run_web.ps1`. It binds to `127.0.0.1:5000`; do not expose this assessment interface publicly.

## ThreatLens Online

ThreatLens Online is a separate Flask application with user registration, email verification, login/logout, password recovery, Argon2id password hashing, revocable server-side sessions, CSRF protection, and database-backed rate limiting. Assessment records and results are stored in the separate `data/threatlens_online.sqlite3` database during local development; they are not connected to the original assessment database.

Authenticated users can:

- Create draft assessment records and view their own assessment history and dashboard totals.
- Enter TCP observations manually, including open, closed, or filtered/unknown states.
- Enter web observations manually, including a stored URL, selected security-header values, HTTP status, and a TLS note. URLs are validated as data only.
- Record and update findings with informational, low, medium, high, or critical severity, recommendation, affected component, and workflow status.
- Generate private HTML reports from saved records and preview or download them through owner-checked routes.

**Live TCP, port, HTTP, web, vulnerability, and other online assessment execution is not implemented.** Manual observations are user-provided and are not independently verified. Creating records, changing statuses, and generating reports does not contact the target. Report files are stored locally outside static assets; production deployment requires deliberately configured private persistent storage.

### Run ThreatLens Online locally

ThreatLens Online local development uses Python 3.14. Email verification and password recovery require a local Mailpit instance. Download Mailpit separately and keep the executable local; project instructions and loopback-only ports are in [THREATLENS_ONLINE.md](documentation/THREATLENS_ONLINE.md).

From the repository root, start Mailpit bound to loopback:

```powershell
.\mailpit.exe --smtp 127.0.0.1:1025 --listen 127.0.0.1:8025
```

In another PowerShell window:

```powershell
.\run_threatlens_online.ps1 -InstallDependencies
```

On later runs, use `.\run_threatlens_online.ps1`. The helper applies only Online migrations and starts the Online application on `127.0.0.1:5001`. Register a disposable local account and verify it through Mailpit. Do not use production credentials in a local test environment.

## Data, configuration, and privacy

- Local engine database: `data\cybersecurity_assessment.db`.
- Online development database: `data\threatlens_online.sqlite3`.
- Local engine reports: `reports\`.
- Online private reports: `data\threatlens_online_reports\`.
- Local allowlists and settings: `config\approved_targets.json` and `config\app_settings.json`.

Databases, database backups, environment files, active local configuration, generated reports, the Mailpit executable, and the virtual environment are local/private files and are excluded by `.gitignore`. Do not add credentials, tokens, or real secrets to source control.

## Tests

Run the project test suite from the repository root:

```powershell
$env:PYTHONPATH = ".\src"
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Assessment-engine tests use controlled loopback fixtures; no test should target a public or third-party system. The Online tests use isolated databases and do not run assessments.

## Documentation

- [ThreatLens Online setup, security controls, migrations, and limitations](documentation/THREATLENS_ONLINE.md)
- [User guide](documentation/USER_GUIDE.md)
- [Technical report](documentation/TECHNICAL_REPORT.md)
- [Test results and historical verification notes](documentation/TEST_RESULTS.md)

The Render and Vercel configuration files apply to the existing original application. They do not configure or deploy ThreatLens Online.
