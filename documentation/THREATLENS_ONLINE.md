# ThreatLens Online

ThreatLens Online is a separate account-based Flask application. It does not
import or call the original local assessment engine in `src/cyber_assessment/`.
Its SQLite development database and Alembic history are separate from the
original application. ThreatLens Online does not provide public scanning or
assessment execution.

## Online assessment records and results management

ThreatLens Online stores assessment metadata and saved results in its own
database. The Online user primary key is an integer; every assessment has a
required `owner_user_id` foreign key to `online_users.id`. Queries for lists,
details, dashboard counts, and each result collection are scoped to the current
authenticated user. A record belonging to another user is returned as not
found. Assessment deletion cascades to its saved results and report metadata;
user deletion cascades to the user's assessments, matching the existing
account-token/session deletion policy.

The additive Alembic revisions `0004_online_assessment_records` and
`0005_manual_results_and_status` follow `0003_password_reset_tokens`. They add
and extend:

- `online_assessments`: unique UUID, owner, title, stored target string, type
  (`tcp`, `web`, or `combined`), status, creation/start/completion/status-update
  timestamps, and optional summary.
- `online_tcp_results`: port (database-checked from 1 through 65535), state
  (`open`, `closed`, or `filtered_unknown`), optional service/evidence,
  observation time, and a database-checked `manual` source marker.
- `online_web_results`: manually recorded target URL, check name, result status,
  severity, optional HTTP status/security headers/TLS note/JSON evidence,
  recommendation, observation time, and a database-checked `manual` source.
- `online_findings`: title, description, severity, optional JSON evidence,
  recommendation, affected component, workflow status, and creation time.
- `online_assessment_reports`: format, metadata status, creation time, and
  optional private storage reference.

Severity values are `informational`, `low`, `medium`, `high`, and `critical`,
including the critical level already shown by the dashboard. Assessment status
values retain the existing `draft`, `queued`, `running`, `completed`, `failed`,
and `cancelled` values and add `in_progress`. Status changes are explicit user
actions; none start or imply an assessment run. Creating an assessment through
`/assessments/new` saves a `draft` only.

Users can manually add TCP observations and web observations to matching
assessment types, create/edit/delete findings, and set assessment status.
Targets, hostnames, and HTTP/HTTPS URLs are validated as stored strings only;
URL parsing does not resolve a hostname or make a request. Submitted web
headers are limited to a fixed set of security-header names. TCP results have
no socket or scanner path, and web results have no HTTP client path. Values
with unsupported severity, port, status, URL, header, or TLS values are
rejected. Evidence is limited to JSON objects up to 16 KiB.

`AssessmentRepository` verifies ownership before every mutation and joins
result/finding/report reads through the parent assessment and owner. The
database also cascades assessment-owned results and metadata when their
assessment is deleted. `0005_manual_results_and_status` is additive and
preserves the prior migration history; it adds manual-source markers, optional
web observation details, and the status-update timestamp while extending the
assessment status constraint.

Report generation creates a self-contained HTML file using only stored
assessment data. Content is HTML-escaped; obvious credential values in
sensitive evidence fields, key/value assignments, and bearer tokens are
redacted. The report states that no automated assessment was performed and that
manual observations are unverified. Files use unpredictable names and are
stored in the Online private report directory outside static assets. Preview
and download routes verify both the authenticated owner and the report's
parent assessment before serving a file. Report metadata is changed to
`generated` only after the file has been written; failures are marked `failed`
and do not produce a success-shaped response. These local files require a
private persistent volume or a separately designed private object store before
deployment to infrastructure with ephemeral filesystems.

The dashboard now reports the signed-in user's assessment count, completed
record count, finding count, severity totals, and recent history. It reads only
Online-owned records and uses empty states when none exist. The demo snapshot
contract remains test-only; normal dashboard data comes from Online's
persistent repository. The individual assessment page includes result-entry
forms, finding management, status updates, report metadata, and private report
links.

**Live TCP, port, web, vulnerability, and other network assessments are not
implemented in this milestone.** There is no route or worker that launches
checks; stored observations are manually entered and are not proof that a scan
was run. Future execution must use a separately designed, private worker and
must not connect Online to the original assessment database or reuse the
loopback-only local engine as a public scanning service.

## Security controls

- Passwords use Argon2id hashes and are checked against length, character-class,
  and common-password requirements.
- New accounts receive the ordinary user role. Email verification is required
  before login. Verification and password-reset links use random, hashed,
  expiring, single-use tokens.
- Login, registration, verification resend, and password recovery have
  persistent database-backed rate limits. Client-supplied forwarding headers
  are not trusted for the client address.
- Authentication sessions are stored server-side. The database stores a hash
  of the session identifier; successful login rotates the session and logout
  revokes it. Sessions expire after 30 minutes.
- State-changing requests require CSRF tokens. Session cookies are HTTP-only,
  SameSite=Lax, and Secure in production. Security headers include a
  restrictive Content Security Policy.
- User data is accessed through SQLAlchemy parameterized expressions. Account
  uniqueness is enforced by the database.
- Administrator access is never granted during registration. Promotion is
  available only through the local `promote-admin` operator command, requires
  explicit confirmation, and only accepts a verified account.
- Verification/reset secrets are placed in URL fragments, not query strings,
  so they are not sent in HTTP requests or normal access-log request targets.
  The local script copies the fragment into the CSRF-protected form and removes
  it from browser history.

## Local setup (Windows 10/11, Python 3.14)

Use the repository's existing `.venv` or let the helper create it and install
the project requirements. The helper forces development mode, a separate
ThreatLens Online SQLite file, local-only SMTP settings, and the application
URL `http://127.0.0.1:5001` for local links. It clears production platform
variables in its child process and starts the web app only on `127.0.0.1`.

1. Install Python 3.14 and make sure the Windows `py` launcher is available.
2. Download the Windows executable for [Mailpit](https://github.com/axllent/mailpit/releases/latest)
   and place it at the repository root as `mailpit.exe` for the command below.
   The executable is ignored by Git and must remain a local tool. Mailpit is
   not a project dependency and no Docker setup is required.
3. In a PowerShell window, start Mailpit bound to loopback:

   ```powershell
   .\mailpit.exe --smtp 127.0.0.1:1025 --listen 127.0.0.1:8025
   ```

   Open `http://127.0.0.1:8025` to view messages. Keep this process running.
4. In a second PowerShell window at the repository root, create/install the
   environment, apply Online migrations, and start the application:

   ```powershell
   .\run_threatlens_online.ps1 -InstallDependencies
   ```

   If `.venv` and its dependencies are already ready, use:

   ```powershell
   .\run_threatlens_online.ps1
   ```

   If PowerShell blocks the script, run it for this process only:

   ```powershell
   powershell.exe -ExecutionPolicy Bypass -File .\run_threatlens_online.ps1
   ```
5. Open `http://127.0.0.1:5001` in a browser and register a disposable test
   account. Open Mailpit at `http://127.0.0.1:8025`, open the verification
   message, and follow its link. Verification remains required in development.
6. Log in, open the dashboard, then use the logout form. To test password
   recovery, request a reset from the login page, open the reset email in
   Mailpit, and submit a new valid password.
7. Registration cannot create an administrator. A regular user should receive
   a forbidden response when opening `/admin`. To test the separately
   restricted operator procedure, stop the server and run:

   ```powershell
   .\run_threatlens_online.ps1 -PromoteAdmin
   ```

   Enter the verified account's email and confirm the prompt. Restart the
   server normally to test the administrator page. Do not use a real or
   production account for this local exercise.

The PowerShell helper can also apply migrations without starting the web
server:

```powershell
.\run_threatlens_online.ps1 -MigrateOnly
```

The helper's local configuration uses these values:

```text
THREATLENS_ONLINE_ENV=development
THREATLENS_ONLINE_PUBLIC_URL=http://127.0.0.1:5001
THREATLENS_ONLINE_SQLITE_PATH=<repository>\data\threatlens_online.sqlite3
THREATLENS_ONLINE_SMTP_HOST=127.0.0.1
THREATLENS_ONLINE_SMTP_PORT=1025
THREATLENS_ONLINE_SMTP_TLS_MODE=none
THREATLENS_ONLINE_SMTP_SENDER=noreply@localhost
```

Mailpit accepts unauthenticated, unencrypted SMTP only for this loopback
development workflow. If it is stopped, verification email delivery fails
clearly; registration is not silently treated as verified. Password reset
requests keep a generic response to avoid account enumeration.

## Configuration

The application reads the following environment variables:

| Variable | Development | Production |
|---|---|---|
| `THREATLENS_ONLINE_ENV` | `development` | Must be `production` |
| `THREATLENS_ONLINE_SECRET_KEY` | Generated for each process if absent | Required high-entropy secret, at least 43 characters |
| `DATABASE_URL` | Ignored; use the separate SQLite path | Required PostgreSQL URL; normalized to `sslmode=verify-full` |
| `THREATLENS_ONLINE_SQLITE_PATH` | Optional path for Online's SQLite database | Not used |
| `THREATLENS_ONLINE_PUBLIC_URL` | Defaults to `http://127.0.0.1:5001` | Required HTTPS URL |
| `THREATLENS_ONLINE_SMTP_HOST` | Usually `127.0.0.1` | Required SMTP server |
| `THREATLENS_ONLINE_SMTP_PORT` | Usually `1025` | Required SMTP port |
| `THREATLENS_ONLINE_SMTP_TLS_MODE` | `none`, only for local SMTP | `starttls` or `ssl`; `none` is rejected |
| `THREATLENS_ONLINE_SMTP_USERNAME` | Optional | Required |
| `THREATLENS_ONLINE_SMTP_PASSWORD` | Optional | Required |
| `THREATLENS_ONLINE_SMTP_SENDER` | Required to send messages | Required |

Production secrets must be generated with a cryptographically secure random
number generator, stored in the hosting provider's secret manager, and never
committed. The length/entropy checks reject weak values but cannot establish
how a secret was generated. To generate a URL-safe 48-byte secret in
PowerShell, run this locally and copy the output directly to the provider's
secret manager (do not save it in the repository):

```powershell
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 48
$rng.GetBytes($bytes)
$secret = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
$rng.Dispose()
$secret
```

For PostgreSQL, supply the database provider's trusted CA certificate. Configure
libpq/psycopg to use it with `PGSSLROOTCERT` or the `sslrootcert` URL parameter.
Keep `sslmode=verify-full`: this verifies both the certificate chain and the
server hostname. Do not use a self-signed certificate without explicitly
trusting its CA, and do not weaken TLS verification to resolve connection
errors.

Migrations use the independent `alembic-online.ini` configuration and the
Online database URL. Apply them using the helper or, after setting the same
environment variables, with:

```powershell
$env:PYTHONPATH = ".\src"
.\.venv\Scripts\python.exe -m alembic -c alembic-online.ini upgrade head
```

Do not point Online migrations at the original assessment database.

## Password recovery and administrator operations

Password reset requests do not reveal whether an account exists. Only verified
accounts receive reset mail. Reset tokens are random, stored as hashes, expire
after one hour, are single-use, and revoke all active sessions when used. SMTP
delivery must be configured for both verification and password recovery; there
is no insecure token-display fallback.

Use the local, confirmation-prompted command only for explicit administrator
promotion:

```powershell
.\run_threatlens_online.ps1 -PromoteAdmin
```

The account must already exist and have a verified email address. Never expose
this local operator workflow as a public route.

## Tests

Run the complete test suite from the repository root (the duplicate
submission test tree is intentionally excluded):

```powershell
$env:PYTHONPATH = ".\src"
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Known limitations and deployment prerequisites

- ThreatLens Online is account-based only. Public scanning, assessment
  execution, and integration with the original assessment engine are not
  supported.
- TCP and web observations are manually entered. Storing a URL, HTTP status,
  headers, or TLS note does not cause DNS resolution, a socket connection, or
  an HTTP request.
- The HTML report is generated from currently stored records. It is not a
  scan report and does not verify the submitted observations.
- A production deployment needs PostgreSQL, an installed/trusted database CA,
  HTTPS, a securely generated session secret, authenticated TLS SMTP, and
  production environment variables configured in the hosting provider. No
  production deployment is configured by this guide.
- Local email verification uses Mailpit and must not be used as a production
  mail service.
- Rate limiting is database-backed and persistent, but its per-IP controls
  require the application to receive the actual client address from a trusted
  deployment proxy. Do not configure proxy middleware to trust arbitrary
  client-supplied forwarding headers.
- Password strength and email syntax validation do not replace user education,
  monitoring, backups, incident response, or independent deployment review.
- The built-in common-password blocklist is intentionally small and is not a
  breached-password database check.
