# User Guide

This guide covers both the original ThreatLens Local application and the
separate ThreatLens Online record-management application.

## 1. Scope and prerequisites

ThreatLens Local is for authorized, local educational checks only. It rejects
non-loopback IPs even if a configuration file is changed. Do not use it
against public addresses, university networks, or third-party systems.
ThreatLens Online stores account-owned assessment records and manually
provided observations; it does not perform online scanning.

Prerequisites:

- Windows and Python 3.12 or newer for ThreatLens Local; ThreatLens Online's
  local launcher requires Python 3.14.
- The project-local environment at `.venv\Scripts\python.exe`.
- Dependencies from `requirements.txt`.
- Active local assessment configuration in `config/` for ThreatLens Local.

The Online launcher checks specifically for Python 3.14.

## 2. Set up the environment

From the project directory in PowerShell, activate the existing environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

If dependencies have not already been installed, install the project
requirements into this environment:

```powershell
python -m pip install -r requirements.txt
```

Do not install packages globally or into another project's environment.
When the environment is already prepared, no installation is needed.

## 3. Configuration

- `config\approved_targets.json` lists the explicit loopback targets, their approved addresses, ports, and methods.
- `config\app_settings.json` lists the globally approved ports, web ports, timeouts, pacing, redirect limit, and user agent.
- The `.example.json` files are templates.

The current approved TCP ports are **80, 443, 8000, and 8080**. Do not expand the target list or port list without project-owner authorization and a reviewed scope change. The tool independently rejects non-loopback addresses and any hostname resolution set containing a disallowed address.

## 4. Commands

From the project root:

```powershell
.\.venv\Scripts\python.exe -m src.cyber_assessment --help
```

Start a default assessment against an explicitly authorized local target:

```powershell
.\.venv\Scripts\python.exe -m src.cyber_assessment 127.0.0.1
```

Run only the TCP module:

```powershell
.\.venv\Scripts\python.exe -m src.cyber_assessment 127.0.0.1 --tcp-only
```

Run only the web module:

```powershell
.\.venv\Scripts\python.exe -m src.cyber_assessment 127.0.0.1 --web-only
```

The CLI validates the target and approved scope, resolves and checks addresses, then displays the target, resolved addresses, selected methods, approved ports, and loopback/redirect limits. Read this summary. Type exactly `yes` only when you are authorized and the displayed scope is correct. Any other input cancels before assessment connections.

For JSON and HTML output, the default reports directory is `reports\`. An alternate `--reports-dir` must remain inside this project.

## 5. Understanding the results

- **Open:** the TCP connection completed at the time of the check.
- **Closed:** the local endpoint explicitly refused the connection.
- **Filtered/unknown:** timeout or another ambiguous error prevented a conclusion.
- **Likely service:** a low-confidence conventional port label, not verified software identification.
- **Informational/Low/Medium/High:** project-specific qualitative priorities, not CVSS scores or proof of exploitability.
- **Module status:** a module may succeed, be partial, fail, or be skipped. Successful observations from another module are preserved.

Web results cover selected headers, redirect behavior, TLS verification, and cookie attribute presence. The tool does not store raw cookie values, credentials, or complete response bodies. Missing headers should be reviewed in application context.

## 6. Data locations

- Local-engine database: `data\cybersecurity_assessment.db`.
- JSON and HTML reports: `reports\assessment-<assessment-id>.json` and `.html`.

These are created only after a confirmed local assessment. Treat the database
and generated reports as private local data.

## 7. ThreatLens Online

ThreatLens Online runs separately from the original assessment engine. The
Windows launcher requires Python 3.14 and applies migrations to its own
database, `data\threatlens_online.sqlite3`. Do not point it at
`data\cybersecurity_assessment.db`.

For local email verification and password recovery, download Mailpit's Windows
executable separately and keep it out of Git. From the repository root, start
it in a PowerShell window:

```powershell
.\mailpit.exe --smtp 127.0.0.1:1025 --listen 127.0.0.1:8025
```

In another PowerShell window, start Online:

```powershell
.\run_threatlens_online.ps1 -InstallDependencies
```

Use `.\run_threatlens_online.ps1` on subsequent starts. The application binds
to `127.0.0.1:5001`. Register a disposable local account, open the verification
message in Mailpit, and follow its link before logging in.

An authenticated user can create a draft record, review assessment history,
manually enter TCP and web observations, manage findings, update record status,
and generate a private HTML report from stored information. A web URL is stored
after local validation; Online does not fetch it. Manually entered port states
and web observations are not independently verified. **ThreatLens Online does
not perform live scans or contact the target.**

Online report files default to
`data\threatlens_online_reports\`, outside the public static directory. The
directory is excluded from Git. A production deployment must provide private,
persistent report storage and must be separately reviewed and configured.

## 8. Running tests

From the project root:

```powershell
$env:PYTHONPATH = ".\src"
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The original assessment-engine tests use mocks and controlled loopback
fixtures. Online tests use isolated databases. Do not replace test targets with
public hosts. See [TEST_RESULTS.md](./TEST_RESULTS.md) for the latest recorded
test selection and its exclusions.

## 9. Troubleshooting

- **Target denied:** confirm the exact host appears in `approved_targets.json` and resolves only to the listed loopback IPs.
- **DNS or scope error:** the CLI fails closed before confirmation if resolution fails, returns no addresses, or includes any unapproved address.
- **Connection timeout:** the result is filtered/unknown or a web transport failure; it is not proof that the service is closed.
- **TLS error:** the certificate did not verify for the validated hostname. Do not disable verification to make the check pass.
- **Local-engine report path denied:** use a directory within this project.
- **Online verification email not received:** confirm Mailpit is running on
  loopback port 1025 and check its web UI on loopback port 8025.
- **Online report unavailable:** confirm the private report directory exists
  and that the deployment provides persistent private storage.
- **Local test server does not respond:** verify the identified local server and fixture with project-owner approval. Do not stop or replace a process unless its identity and authorization are established.

## 10. Historical local integration record

The earlier localhost assessment and test-server recovery are historical
project evidence, not current environment status. Refer to
[TECHNICAL_REPORT.md](./TECHNICAL_REPORT.md) and
[TEST_RESULTS.md](./TEST_RESULTS.md) for that snapshot and its limitations.
