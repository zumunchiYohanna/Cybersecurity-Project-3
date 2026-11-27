from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import time
import uuid
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from alembic import command
from alembic.config import Config
from argon2 import PasswordHasher
from sqlalchemy import select

from threatlens_online.app import create_app, password_is_valid
from threatlens_online.config import (
    PROJECT_ROOT,
    database_url,
    normalize_postgresql_url,
    secret_key,
    smtp_tls_mode,
)
from threatlens_online.dashboard import (
    AssessmentActivity,
    DashboardSnapshot,
    FindingCounts,
)
from threatlens_online.database import AssessmentRepository, is_duplicate_email_error
from threatlens_online.models import (
    AssessmentFinding,
    AssessmentReport,
    EmailVerificationToken,
    OnlineAssessment,
    OnlineSession,
    PasswordResetToken,
    TCPAssessmentResult,
    User,
    UserRole,
    WebAssessmentResult,
)
from sqlalchemy.exc import IntegrityError


class OnlineAccountTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(
            prefix="threatlens-online-test-"
        )
        self.addCleanup(self.temp_dir.cleanup)
        database_path = Path(self.temp_dir.name) / "online-test.sqlite3"
        self.sent_emails = []
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-only-online-session-key",
                "DATABASE_URL": f"sqlite:///{database_path.as_posix()}",
                "ASSESSMENT_REPORT_DIRECTORY": Path(self.temp_dir.name) / "reports",
                "PUBLIC_URL": "https://threatlens.example.test",
                "EMAIL_DELIVER": lambda recipient, subject, body: self.sent_emails.append(
                    (recipient, subject, body)
                ),
                "ARGON2_TIME_COST": 1,
                "ARGON2_MEMORY_COST": 1024,
                "ARGON2_PARALLELISM": 1,
            }
        )
        self.addCleanup(self.app.extensions["threatlens_online.engine"].dispose)
        self.client = self.app.test_client()

    def csrf_token(self):
        with self.client.session_transaction() as browser_session:
            return browser_session["_csrf_token"]

    def post_form(self, path, values, *, csrf=True):
        payload = dict(values)
        if csrf:
            payload["csrf_token"] = self.csrf_token()
        return self.client.post(path, data=payload)

    def register(self, *, role=None):
        self.client.get("/register")
        payload = {
            "full_name": "Avery Example",
            "email": "Avery@Example.test",
            "password": "Correct Horse Battery 7!",
        }
        if role is not None:
            payload["role"] = role
        email_count = len(self.sent_emails)
        response = self.post_form("/register", payload)
        if len(self.sent_emails) > email_count:
            self.verify_latest_email()
        return response

    def latest_email_url(self):
        body = self.sent_emails[-1][2]
        match = re.search(r"https?://[^\s<>]+", body)
        self.assertIsNotNone(match)
        return match.group(0)

    def email_token(self, url):
        return parse_qs(urlsplit(url).fragment)["token"][0]

    def verify_latest_email(self):
        verification_url = self.latest_email_url()
        parts = urlsplit(verification_url)
        self.assertEqual(parts.query, "")
        self.client.get(parts.path)
        return self.post_form(
            "/verify-email",
            {"token": self.email_token(verification_url)},
        )

    def user(self):
        factory = self.app.extensions["threatlens_online.session_factory"]
        with factory() as db:
            return db.scalar(select(User).where(User.email == "avery@example.test"))

    def login(self, password="Correct Horse Battery 7!"):
        self.client.get("/login")
        return self.post_form(
            "/login",
            {"email": "AVERY@example.test", "password": password},
        )

    def authenticate_client(self, client, email):
        factory = self.app.extensions["threatlens_online.session_factory"]
        session_id = secrets.token_urlsafe(32)
        with factory() as db, db.begin():
            user = User(
                full_name="Assessment Test User",
                email=email,
                password_hash="test-only-not-used",
                email_verified=True,
                role=UserRole.USER.value,
            )
            db.add(user)
            db.flush()
            user_id = user.id
            db.add(
                OnlineSession(
                    session_hash=hashlib.sha256(session_id.encode()).hexdigest(),
                    user_id=user_id,
                    expires_at=int(time.time()) + 1800,
                )
            )
        with client.session_transaction() as browser_session:
            browser_session["user_id"] = user_id
            browser_session["session_id"] = session_id
            browser_session["_csrf_token"] = secrets.token_urlsafe(32)
        return user_id

    def request_password_reset(self, email="avery@example.test"):
        self.client.get("/password-reset")
        return self.post_form("/password-reset", {"email": email})

    def reset_latest_password(self, password="New Secure Horse 8! Battery"):
        reset_url = self.latest_email_url()
        parts = urlsplit(reset_url)
        self.assertEqual(parts.query, "")
        self.client.get(parts.path)
        return self.post_form(
            "/password-reset/confirm",
            {
                "token": self.email_token(reset_url),
                "password": password,
            },
        )

    def test_registration_hashes_password_as_argon2id_and_ignores_role_input(self):
        response = self.register(role=UserRole.ADMINISTRATOR.value)

        self.assertEqual(response.status_code, 302)
        user = self.user()
        self.assertIsNotNone(user)
        self.assertEqual(user.role, UserRole.USER.value)
        self.assertTrue(user.email_verified)
        self.assertTrue(user.password_hash.startswith("$argon2id$"))
        test_hasher = PasswordHasher(
            time_cost=1,
            memory_cost=1024,
            parallelism=1,
        )
        self.assertTrue(test_hasher.verify(user.password_hash, "Correct Horse Battery 7!"))
        self.assertNotEqual(user.password_hash, "Correct Horse Battery 7!")

    def test_registration_rejects_bad_inputs_and_duplicate_email(self):
        self.client.get("/register")
        invalid = self.post_form(
            "/register",
            {
                "full_name": "Avery",
                "email": "not-an-email",
                "password": "Correct Horse Battery 7!",
            },
        )
        self.assertEqual(invalid.status_code, 400)

        first = self.register()
        self.assertEqual(first.status_code, 302)
        self.client.get("/register")
        duplicate = self.post_form(
            "/register",
            {
                "full_name": "Another Avery",
                "email": "AVERY@example.test",
                "password": "Another Correct Horse 8!",
            },
        )
        self.assertEqual(duplicate.status_code, 302)
        self.assertEqual(duplicate.headers["Location"], first.headers["Location"])
        self.assertNotIn(b"already exists", duplicate.data)

    def test_password_strength_and_length_validation(self):
        for password in (
            "short12!",
            "passwordpassword",
            "alllowercasepassword",
            "123456789012",
            "Correct Horse Battery 7!" * 6,
        ):
            with self.subTest(password=password):
                self.assertFalse(password_is_valid(password))
        self.assertTrue(password_is_valid("Correct Horse Battery 7!"))
        self.assertFalse(password_is_valid(None))

    def test_registration_requires_email_verification_before_login(self):
        self.client.get("/register")
        response = self.post_form(
            "/register",
            {
                "full_name": "Avery Example",
                "email": "avery@example.test",
                "password": "Correct Horse Battery 7!",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertFalse(self.user().email_verified)

        rejected = self.login()
        self.assertEqual(rejected.status_code, 401)
        self.client.get("/login")
        unknown = self.post_form(
            "/login",
            {"email": "missing@example.test", "password": "Correct Horse Battery 7!"},
        )
        self.assertEqual(unknown.status_code, rejected.status_code)
        self.assertEqual(unknown.data, rejected.data)
        verification_url = self.latest_email_url()
        verification_parts = urlsplit(verification_url)
        self.client.get(verification_parts.path)
        missing_csrf = self.client.post(
            "/verify-email",
            data={"token": self.email_token(verification_url)},
        )
        self.assertEqual(missing_csrf.status_code, 400)
        verified = self.verify_latest_email()
        self.assertEqual(verified.status_code, 302)
        self.assertTrue(self.user().email_verified)
        self.assertEqual(self.login().status_code, 302)

    def test_unverified_users_can_resend_verification(self):
        self.client.get("/register")
        self.post_form(
            "/register",
            {
                "full_name": "Avery Example",
                "email": "avery@example.test",
                "password": "Correct Horse Battery 7!",
            },
        )
        self.client.get("/resend-verification")
        missing_csrf = self.client.post(
            "/resend-verification",
            data={"email": "avery@example.test"},
        )
        self.assertEqual(missing_csrf.status_code, 400)
        self.client.get("/resend-verification")
        response = self.post_form(
            "/resend-verification",
            {"email": "avery@example.test"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(self.sent_emails), 2)
        self.assertEqual(self.verify_latest_email().status_code, 302)
        self.assertTrue(self.user().email_verified)

    def test_verification_tokens_expire_and_are_single_use(self):
        self.client.get("/register")
        self.post_form(
            "/register",
            {
                "full_name": "Avery Example",
                "email": "avery@example.test",
                "password": "Correct Horse Battery 7!",
            },
        )
        verification_url = self.latest_email_url()
        token = self.email_token(verification_url)
        factory = self.app.extensions["threatlens_online.session_factory"]
        with factory() as db, db.begin():
            saved_token = db.scalar(select(EmailVerificationToken))
            self.assertNotEqual(saved_token.token_hash, token)
            saved_token.expires_at = int(time.time()) - 1

        parts = urlsplit(verification_url)
        self.assertEqual(
            self.client.get(parts.path).status_code,
            200,
        )
        self.assertEqual(
            self.post_form("/verify-email", {"token": token}).status_code,
            400,
        )
        self.client.get("/resend-verification")
        self.post_form(
            "/resend-verification",
            {"email": "avery@example.test"},
        )
        fresh_url = self.latest_email_url()
        fresh_parts = urlsplit(fresh_url)
        self.assertEqual(
            self.client.get(fresh_parts.path).status_code,
            200,
        )
        self.verify_latest_email()
        self.assertEqual(
            self.post_form(
                "/verify-email",
                {"token": self.email_token(fresh_url)},
            ).status_code,
            400,
        )

    def test_password_reset_requests_do_not_enumerate_accounts(self):
        self.register()
        self.client.get("/login")

        missing = self.request_password_reset("missing@example.test")
        self.assertEqual(missing.status_code, 302)
        missing_page = self.client.get("/login").data

        known = self.request_password_reset("avery@example.test")
        self.assertEqual(known.status_code, 302)
        known_page = self.client.get("/login").data
        self.assertEqual(known_page, missing_page)
        self.assertIn(b"If a verified account exists", known_page)
        self.assertEqual(
            self.sent_emails[-1][1],
            "Reset your ThreatLens Online password",
        )

    def test_password_reset_changes_password_and_revokes_sessions(self):
        self.register()
        old_hash = self.user().password_hash
        self.login()
        copied_cookie = self.client.get_cookie("threatlens_online_session")
        replay_client = self.app.test_client()
        replay_client.set_cookie(
            "threatlens_online_session",
            copied_cookie.value,
        )

        self.assertEqual(self.request_password_reset().status_code, 302)
        reset_url = self.latest_email_url()
        reset_parts = urlsplit(reset_url)
        token = self.email_token(reset_url)
        factory = self.app.extensions["threatlens_online.session_factory"]
        with factory() as db:
            reset_token = db.scalar(select(PasswordResetToken))
            self.assertNotEqual(reset_token.token_hash, token)

        self.client.get(reset_parts.path)
        missing_csrf = self.client.post(
            "/password-reset/confirm",
            data={
                "token": token,
                "password": "New Secure Horse 8! Battery",
            },
        )
        self.assertEqual(missing_csrf.status_code, 400)
        self.client.get(reset_parts.path)
        weak_password = self.post_form(
            "/password-reset/confirm",
            {"token": token, "password": "alllowercasepassword"},
        )
        self.assertEqual(weak_password.status_code, 400)
        reset = self.reset_latest_password()
        self.assertEqual(reset.status_code, 302)
        self.assertNotEqual(self.user().password_hash, old_hash)

        with factory() as db:
            self.assertEqual(db.scalar(select(OnlineSession)), None)
            self.assertEqual(db.scalar(select(PasswordResetToken)), None)
        self.assertEqual(replay_client.get("/dashboard").status_code, 302)
        self.assertEqual(self.login().status_code, 401)
        self.assertEqual(self.login("New Secure Horse 8! Battery").status_code, 302)
        self.assertEqual(
            self.post_form(
                "/password-reset/confirm",
                {"token": token, "password": "Another New Secure 9! Battery"},
            ).status_code,
            400,
        )

    def test_password_reset_tokens_expire(self):
        self.register()
        self.request_password_reset()
        reset_url = self.latest_email_url()
        parts = urlsplit(reset_url)
        token = self.email_token(reset_url)
        factory = self.app.extensions["threatlens_online.session_factory"]
        with factory() as db, db.begin():
            saved_token = db.scalar(select(PasswordResetToken))
            saved_token.expires_at = int(time.time()) - 1
        self.assertEqual(
            self.post_form(
                "/password-reset/confirm",
                {"token": token, "password": "Another New Secure 9! Battery"},
            ).status_code,
            400,
        )

    def test_missing_smtp_fails_registration_without_creating_account(self):
        self.app.config.pop("EMAIL_DELIVER")
        self.app.config.update(
            SMTP_HOST="",
            SMTP_USERNAME="",
            SMTP_PASSWORD="",
            SMTP_SENDER="",
        )
        self.client.get("/register")
        response = self.post_form(
            "/register",
            {
                "full_name": "Avery Example",
                "email": "avery@example.test",
                "password": "Correct Horse Battery 7!",
            },
        )
        self.assertEqual(response.status_code, 503)
        self.assertIsNone(self.user())

    def test_registration_is_rate_limited(self):
        for index in range(5):
            self.client.get("/register")
            response = self.post_form(
                "/register",
                {
                    "full_name": f"Avery Example {index}",
                    "email": f"avery{index}@example.test",
                    "password": "Correct Horse Battery 7!",
                },
            )
            self.assertEqual(response.status_code, 302)
        self.client.get("/register")
        limited = self.post_form(
            "/register",
            {
                "full_name": "Sixth Example",
                "email": "sixth@example.test",
                "password": "Correct Horse Battery 7!",
            },
        )
        self.assertEqual(limited.status_code, 429)

    def test_login_is_rate_limited(self):
        for _ in range(10):
            self.client.get("/login")
            response = self.post_form(
                "/login",
                {"email": "unknown@example.test", "password": "Wrong Password 7!"},
            )
            self.assertEqual(response.status_code, 401)
        self.client.get("/login")
        limited = self.post_form(
            "/login",
            {"email": "unknown@example.test", "password": "Wrong Password 7!"},
        )
        self.assertEqual(limited.status_code, 429)

    def test_login_rate_limit_ignores_untrusted_forwarded_headers(self):
        for attempt in range(10):
            self.client.get("/login")
            response = self.client.post(
                "/login",
                data={
                    "email": "unknown@example.test",
                    "password": "Wrong Password 7!",
                    "csrf_token": self.csrf_token(),
                },
                headers={"X-Forwarded-For": f"198.51.100.{attempt + 1}"},
            )
            self.assertEqual(response.status_code, 401)
        self.client.get("/login")
        limited = self.client.post(
            "/login",
            data={
                "email": "unknown@example.test",
                "password": "Wrong Password 7!",
                "csrf_token": self.csrf_token(),
            },
            headers={"X-Forwarded-For": "203.0.113.99"},
        )
        self.assertEqual(limited.status_code, 429)

    def test_login_rotates_session_and_uses_generic_failure_message(self):
        self.register()
        self.client.get("/login")
        old_csrf = self.csrf_token()
        response = self.post_form(
            "/login",
            {"email": "avery@example.test", "password": "wrong password"},
        )
        self.assertEqual(response.status_code, 401)
        self.assertIn(b"Invalid email or password", response.data)

        self.client.get("/login")
        success = self.post_form(
            "/login",
            {
                "email": "AVERY@example.test",
                "password": "Correct Horse Battery 7!",
            },
        )
        self.assertEqual(success.status_code, 302)
        with self.client.session_transaction() as browser_session:
            self.assertEqual(browser_session["user_id"], self.user().id)
            self.assertNotEqual(browser_session["_csrf_token"], old_csrf)
            self.assertTrue(browser_session.permanent)

    def test_logout_revokes_copied_session_cookie(self):
        self.register()
        self.login()
        cookie = self.client.get_cookie("threatlens_online_session")
        self.assertIsNotNone(cookie)
        with self.client.session_transaction() as browser_session:
            raw_session_id = browser_session["session_id"]
        factory = self.app.extensions["threatlens_online.session_factory"]
        with factory() as db:
            saved_session = db.scalar(select(OnlineSession))
            self.assertNotEqual(saved_session.session_hash, raw_session_id)
        replay_client = self.app.test_client()
        replay_client.set_cookie("threatlens_online_session", cookie.value)

        self.client.get("/dashboard")
        self.post_form("/logout", {})
        replayed = replay_client.get("/dashboard")
        self.assertEqual(replayed.status_code, 302)

    def test_logout_requires_csrf_and_clears_authenticated_session(self):
        self.register()
        self.login()
        missing_token = self.client.post("/logout")
        self.assertEqual(missing_token.status_code, 400)

        self.client.get("/dashboard")
        response = self.post_form("/logout", {})
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as browser_session:
            self.assertNotIn("user_id", browser_session)

    def test_expired_server_side_session_is_rejected(self):
        self.register()
        self.login()
        factory = self.app.extensions["threatlens_online.session_factory"]
        with factory() as db, db.begin():
            saved_session = db.scalar(select(OnlineSession))
            saved_session.expires_at = int(time.time()) - 1

        response = self.client.get("/dashboard")

        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as browser_session:
            self.assertNotIn("user_id", browser_session)

    def test_dashboard_and_administrator_access_are_role_protected(self):
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(self.client.get("/admin").status_code, 302)
        self.register()
        self.login()
        dashboard = self.client.get("/dashboard")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"Welcome, Avery Example", dashboard.data)
        self.assertIn(b"avery@example.test", dashboard.data)
        self.assertIn(b"Overview", dashboard.data)
        self.assertNotIn(b"Administration", dashboard.data)
        self.assertEqual(self.client.get("/admin").status_code, 403)

    def test_dashboard_shows_persistent_empty_state_without_sample_statistics(self):
        self.register()
        self.login()

        response = self.client.get("/dashboard")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"No assessment records are available yet", response.data)
        self.assertIn(b"0", response.data)
        self.assertIn(b"Create assessment draft", response.data)
        for severity in (b"Critical", b"High", b"Medium", b"Low"):
            with self.subTest(severity=severity):
                self.assertIn(severity, response.data)
        self.assertNotIn(b"DEMO DATA", response.data)
        self.assertIn(b"Severity totals are based on your assessment records", response.data)

    def test_assessment_draft_creation_is_persistent_and_does_not_execute(self):
        owner_id = self.authenticate_client(self.client, "draft-owner@example.test")

        response = self.post_form(
            "/assessments/new",
            {
                "title": "Local test record",
                "target": "example.invalid",
                "assessment_type": "tcp",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertIn("/assessments/", response.headers["Location"])
        factory = self.app.extensions["threatlens_online.session_factory"]
        with factory() as db:
            assessment = db.scalar(
                select(OnlineAssessment).where(
                    OnlineAssessment.owner_user_id == owner_id
                )
            )
        self.assertIsNotNone(assessment)
        self.assertEqual(assessment.title, "Local test record")
        self.assertEqual(assessment.target, "example.invalid")
        self.assertEqual(assessment.status, "draft")
        self.assertNotIn("cyber_assessment.assessment_runner", self.app.extensions)

    def test_assessment_routes_require_authentication_and_hide_other_users_records(self):
        record_owner = self.authenticate_client(self.client, "record-owner@example.test")
        repository: AssessmentRepository = self.app.extensions[
            "threatlens_online.assessment_repository"
        ]
        assessment_id = repository.create_assessment(
            record_owner, "Private record", "private.example.test", "combined"
        )
        repository.add_tcp_result(
            record_owner, assessment_id, 443, "open", "https"
        )

        other_client = self.app.test_client()
        other_user = self.authenticate_client(other_client, "other-user@example.test")
        self.assertEqual(other_client.get("/assessments").status_code, 200)
        self.assertNotIn(b"Private record", other_client.get("/assessments").data)
        owner_history = self.client.get("/assessments")
        self.assertIn(b"Private record", owner_history.data)
        self.assertNotIn(b"Private record", other_client.get("/assessments").data)
        self.assertEqual(
            other_client.get(f"/assessments/{assessment_id}").status_code, 404
        )
        self.assertIsNone(repository.get_assessment(other_user, assessment_id))
        with self.assertRaisesRegex(LookupError, "Assessment not found"):
            repository.add_tcp_result(other_user, assessment_id, 80, "closed")

        anonymous_client = self.app.test_client()
        self.assertEqual(anonymous_client.get("/assessments").status_code, 302)
        self.assertEqual(anonymous_client.get("/assessments/new").status_code, 302)
        self.assertEqual(
            anonymous_client.get(f"/assessments/{assessment_id}").status_code, 302
        )

    def test_assessment_result_storage_validates_values_and_renders_all_sections(self):
        owner_id = self.authenticate_client(self.client, "results-owner@example.test")
        repository: AssessmentRepository = self.app.extensions[
            "threatlens_online.assessment_repository"
        ]
        assessment_id = repository.create_assessment(
            owner_id, "Results record", "stored.example.test", "combined"
        )

        tcp_result_id = repository.add_tcp_result(
            owner_id,
            assessment_id,
            65535,
            "filtered_unknown",
            evidence={"note": "stored observation only"},
        )
        web_result_id = repository.add_web_result(
            owner_id,
            assessment_id,
            "header review",
            "warning",
            "critical",
            "Review the saved observation.",
            {"header": "Content-Security-Policy"},
        )
        finding_id = repository.add_finding(
            owner_id,
            assessment_id,
            "Stored finding",
            "A finding entered for persistence testing.",
            "critical",
            "Review it.",
            "stored.example.test",
            {"source": "test fixture"},
        )
        report_id = repository.add_report(owner_id, assessment_id, "json")

        for invalid_port in (0, 65536, True):
            with self.subTest(port=invalid_port):
                with self.assertRaisesRegex(ValueError, "integer from 1 to 65535"):
                    repository.add_tcp_result(
                        owner_id, assessment_id, invalid_port, "open"
                    )
        with self.assertRaisesRegex(ValueError, "Severity is not supported"):
            repository.add_finding(
                owner_id,
                assessment_id,
                "Invalid severity",
                "Description",
                "urgent",
                "Recommendation",
                "component",
            )
        with self.assertRaisesRegex(ValueError, "begin in pending status"):
            repository.add_report(owner_id, assessment_id, "html", status="generated")
        with self.assertRaisesRegex(ValueError, "Assessment type is not supported"):
            repository.create_assessment(
                owner_id, "Invalid type", "stored.example.test", "scan"
            )

        factory = self.app.extensions["threatlens_online.session_factory"]
        with factory() as db:
            self.assertIsNotNone(db.get(TCPAssessmentResult, tcp_result_id))
            self.assertIsNotNone(db.get(WebAssessmentResult, web_result_id))
            self.assertIsNotNone(db.get(AssessmentFinding, finding_id))
            self.assertIsNotNone(db.get(AssessmentReport, report_id))

        response = self.client.get(f"/assessments/{assessment_id}")
        self.assertEqual(response.status_code, 200)
        for expected in (
            b"Port 65535",
            b"Filtered Unknown",
            b"header review",
            b"Stored finding",
            b"JSON report",
            b"no file is available",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, response.data)

    def test_dashboard_counts_only_current_users_records_and_severities(self):
        owner_id = self.authenticate_client(self.client, "dashboard-owner@example.test")
        repository: AssessmentRepository = self.app.extensions[
            "threatlens_online.assessment_repository"
        ]
        assessment_id = repository.create_assessment(
            owner_id, "Completed record", "dashboard.example.test", "web"
        )
        repository.add_finding(
            owner_id,
            assessment_id,
            "Critical stored finding",
            "Stored only.",
            "critical",
            "Review.",
            "dashboard.example.test",
        )
        other_client = self.app.test_client()
        other_user_id = self.authenticate_client(
            other_client, "dashboard-other@example.test"
        )
        other_assessment_id = repository.create_assessment(
            other_user_id, "Other user's record", "other.example.test", "tcp"
        )
        repository.add_finding(
            other_user_id,
            other_assessment_id,
            "Other user's finding",
            "Must not affect the current user's metrics.",
            "high",
            "Review.",
            "other.example.test",
        )
        factory = self.app.extensions["threatlens_online.session_factory"]
        with factory() as db, db.begin():
            assessment = db.get(OnlineAssessment, assessment_id)
            assessment.status = "completed"
            assessment.completed_at = assessment.created_at

        response = self.client.get("/dashboard")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Completed record", response.data)
        self.assertNotIn(b"Other user's record", response.data)
        self.assertIn(b"1 findings", response.data)
        self.assertIn(b"Completed", response.data)
        self.assertIn(b"Your findings", response.data)
        self.assertIsNotNone(
            re.search(
                rb'class="severity-card severity-critical".*?'
                rb'<strong class="severity-count">\s*1',
                response.data,
                re.S,
            )
        )
        self.assertIsNotNone(
            re.search(
                rb'class="severity-card severity-high".*?'
                rb'<strong class="severity-count">\s*0',
                response.data,
                re.S,
            )
        )

    def test_assessment_creation_post_requires_csrf(self):
        user_id = self.authenticate_client(self.client, "csrf-assessment@example.test")

        response = self.client.post(
            "/assessments/new",
            data={
                "title": "Must not save",
                "target": "example.invalid",
                "assessment_type": "tcp",
            },
        )

        self.assertEqual(response.status_code, 400)
        repository: AssessmentRepository = self.app.extensions[
            "threatlens_online.assessment_repository"
        ]
        self.assertEqual(repository.list_assessments(user_id), [])

    def test_manual_observations_are_stored_without_network_requests(self):
        owner_id = self.authenticate_client(self.client, "manual-results@example.test")
        repository: AssessmentRepository = self.app.extensions[
            "threatlens_online.assessment_repository"
        ]
        assessment_id = repository.create_assessment(
            owner_id, "Manual observations", "example.test", "combined"
        )

        with (
            patch("socket.getaddrinfo", side_effect=AssertionError("DNS was attempted")),
            patch(
                "socket.create_connection",
                side_effect=AssertionError("A connection was attempted"),
            ),
            patch(
                "urllib.request.urlopen",
                side_effect=AssertionError("An HTTP request was attempted"),
            ),
        ):
            tcp_response = self.post_form(
                f"/assessments/{assessment_id}/tcp-observations",
                {
                    "port": "443",
                    "port_state": "open",
                    "service_name": "https",
                    "evidence": "Manually confirmed in an authorized test.",
                },
            )
            web_response = self.post_form(
                f"/assessments/{assessment_id}/web-observations",
                {
                    "target_url": "https://example.test/",
                    "check_name": "Transport headers",
                    "result_status": "warning",
                    "severity": "critical",
                    "http_status": "200",
                    "observed_headers": (
                        "Strict-Transport-Security: max-age=31536000\n"
                        "X-Content-Type-Options: nosniff"
                    ),
                    "tls_observation": "not_checked",
                    "evidence": "Headers copied from an authorized review.",
                    "recommendation": "Review the recorded response headers.",
                },
            )

        self.assertEqual(tcp_response.status_code, 302)
        self.assertEqual(web_response.status_code, 302)
        stored = repository.get_assessment(owner_id, assessment_id)
        self.assertEqual(len(stored["tcp_results"]), 1)
        self.assertEqual(stored["tcp_results"][0]["source"], "manual")
        self.assertEqual(stored["tcp_results"][0]["port"], 443)
        self.assertEqual(len(stored["web_results"]), 1)
        web_result = stored["web_results"][0]
        self.assertEqual(web_result["source"], "manual")
        self.assertEqual(web_result["target_url"], "https://example.test/")
        self.assertEqual(web_result["http_status"], 200)
        self.assertEqual(
            web_result["observed_headers"]["strict-transport-security"],
            "max-age=31536000",
        )
        self.assertEqual(web_result["severity"], "critical")

    def test_manual_result_routes_validate_input_and_enforce_ownership(self):
        owner_id = self.authenticate_client(self.client, "manual-owner@example.test")
        repository: AssessmentRepository = self.app.extensions[
            "threatlens_online.assessment_repository"
        ]
        assessment_id = repository.create_assessment(
            owner_id, "Private manual record", "private.example.test", "combined"
        )
        other_client = self.app.test_client()
        self.authenticate_client(other_client, "manual-other@example.test")
        with other_client.session_transaction() as browser_session:
            csrf_token = browser_session["_csrf_token"]

        cross_user_response = other_client.post(
            f"/assessments/{assessment_id}/tcp-observations",
            data={
                "csrf_token": csrf_token,
                "port": "80",
                "port_state": "closed",
            },
        )
        self.assertEqual(cross_user_response.status_code, 404)
        self.assertEqual(
            other_client.post(
                f"/assessments/{assessment_id}/web-observations",
                data={
                    "csrf_token": csrf_token,
                    "target_url": "https://example.test/?token=should-not-be-stored",
                    "check_name": "Invalid URL",
                    "result_status": "fail",
                    "severity": "high",
                    "recommendation": "Review.",
                },
            ).status_code,
            404,
        )

        invalid_url = self.post_form(
            f"/assessments/{assessment_id}/web-observations",
            {
                "target_url": "file:///etc/passwd",
                "check_name": "Invalid scheme",
                "result_status": "fail",
                "severity": "high",
                "recommendation": "Review.",
            },
        )
        self.assertEqual(invalid_url.status_code, 302)
        self.assertIn(b"HTTP or HTTPS URL", self.client.get(invalid_url.headers["Location"]).data)
        self.assertEqual(repository.get_assessment(owner_id, assessment_id)["web_results"], [])

    def test_assessment_status_and_finding_crud_are_csrf_and_owner_protected(self):
        owner_id = self.authenticate_client(self.client, "finding-owner@example.test")
        repository: AssessmentRepository = self.app.extensions[
            "threatlens_online.assessment_repository"
        ]
        assessment_id = repository.create_assessment(
            owner_id, "Finding workflow", "findings.example.test", "web"
        )
        anonymous_client = self.app.test_client()
        anonymous_client.get("/login")
        with anonymous_client.session_transaction() as browser_session:
            anonymous_csrf_token = browser_session["_csrf_token"]
        self.assertEqual(
            anonymous_client.post(
                f"/assessments/{assessment_id}/status",
                data={"csrf_token": anonymous_csrf_token},
            ).status_code,
            302,
        )
        self.assertEqual(
            self.client.post(f"/assessments/{assessment_id}/status").status_code, 400
        )

        status_response = self.post_form(
            f"/assessments/{assessment_id}/status", {"status": "in_progress"}
        )
        self.assertEqual(status_response.status_code, 302)
        self.assertEqual(
            repository.get_assessment(owner_id, assessment_id)["assessment"]["status"],
            "in_progress",
        )

        create_response = self.post_form(
            f"/assessments/{assessment_id}/findings/new",
            {
                "title": "<script>unsafe</script> manually recorded issue",
                "description": "Stored finding description.",
                "severity": "critical",
                "affected_component": "example.test",
                "evidence": "Copied from an authorized review.",
                "recommendation": "Review the affected component.",
                "status": "open",
            },
        )
        self.assertEqual(create_response.status_code, 302)
        data = repository.get_assessment(owner_id, assessment_id)
        finding = data["findings"][0]
        self.assertEqual(finding["severity"], "critical")
        self.assertEqual(finding["evidence"]["notes"], "Copied from an authorized review.")
        detail = self.client.get(f"/assessments/{assessment_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"&lt;script&gt;unsafe&lt;/script&gt;", detail.data)
        self.assertNotIn(b"<script>unsafe</script>", detail.data)

        invalid_severity = self.post_form(
            f"/assessments/{assessment_id}/findings/{finding['id']}/edit",
            {
                "title": "Invalid severity",
                "description": "No save.",
                "severity": "urgent",
                "affected_component": "example.test",
                "recommendation": "Review.",
                "status": "open",
            },
        )
        self.assertEqual(invalid_severity.status_code, 400)
        self.assertIn(b"Severity is not supported", invalid_severity.data)

        edited = self.post_form(
            f"/assessments/{assessment_id}/findings/{finding['id']}/edit",
            {
                "title": "Updated manual finding",
                "description": "Updated description.",
                "severity": "high",
                "affected_component": "web application",
                "recommendation": "Apply the stored recommendation.",
                "status": "in_progress",
            },
        )
        self.assertEqual(edited.status_code, 302)
        updated_finding = repository.get_assessment(owner_id, assessment_id)["findings"][0]
        self.assertEqual(updated_finding["title"], "Updated manual finding")
        self.assertEqual(updated_finding["status"], "in_progress")

        other_client = self.app.test_client()
        self.authenticate_client(other_client, "finding-other@example.test")
        with other_client.session_transaction() as browser_session:
            other_csrf_token = browser_session["_csrf_token"]
        self.assertEqual(
            other_client.get(
                f"/assessments/{assessment_id}/findings/{finding['id']}/edit"
            ).status_code,
            404,
        )
        self.assertEqual(
            other_client.post(
                f"/assessments/{assessment_id}/findings/{finding['id']}/delete",
                data={"csrf_token": other_csrf_token},
            ).status_code,
            404,
        )
        confirm = self.client.get(
            f"/assessments/{assessment_id}/findings/{finding['id']}/delete"
        )
        self.assertEqual(confirm.status_code, 200)
        deleted = self.post_form(
            f"/assessments/{assessment_id}/findings/{finding['id']}/delete", {}
        )
        self.assertEqual(deleted.status_code, 302)
        self.assertEqual(repository.get_assessment(owner_id, assessment_id)["findings"], [])

    def test_assessment_report_generation_is_private_escaped_and_owner_scoped(self):
        owner_id = self.authenticate_client(self.client, "report-owner@example.test")
        repository: AssessmentRepository = self.app.extensions[
            "threatlens_online.assessment_repository"
        ]
        assessment_id = repository.create_assessment(
            owner_id, "Report <assessment>", "report.example.test", "combined"
        )
        repository.add_tcp_result(
            owner_id,
            assessment_id,
            443,
            "open",
            "https",
            evidence={"api_key": "TCP_SUPERSECRET"},
        )
        repository.add_web_result(
            owner_id,
            assessment_id,
            "Manual header review",
            "warning",
            "critical",
            "Review the recorded value.",
            evidence={"note": "Bearer WEB_SUPERSECRET"},
            target_url="https://report.example.test/",
            http_status=200,
            observed_headers={"x-frame-options": "DENY"},
        )
        repository.add_finding(
            owner_id,
            assessment_id,
            "<script>finding</script>",
            "Manually recorded.",
            "critical",
            "Fix the issue.",
            "report.example.test",
            {"token": "FINDING_SUPERSECRET"},
        )

        generated = self.post_form(
            f"/assessments/{assessment_id}/reports", {}
        )
        self.assertEqual(generated.status_code, 302)
        data = repository.get_assessment(owner_id, assessment_id)
        self.assertEqual(len(data["reports"]), 1)
        report = data["reports"][0]
        self.assertEqual(report["status"], "generated")
        report_path = Path(self.app.config["ASSESSMENT_REPORT_DIRECTORY"]) / report["file_reference"]
        self.assertTrue(report_path.is_file())
        self.assertNotIn(
            Path(self.app.static_folder).resolve(),
            report_path.resolve().parents,
        )

        preview_path = (
            f"/assessments/{assessment_id}/reports/{report['id']}/preview"
        )
        preview = self.client.get(preview_path)
        self.assertEqual(preview.status_code, 200)
        self.assertIn(b"Manually recorded", preview.data)
        self.assertIn(b"not imply that an automated network scan", preview.data)
        self.assertIn(b"&lt;script&gt;finding&lt;/script&gt;", preview.data)
        for secret in (b"TCP_SUPERSECRET", b"WEB_SUPERSECRET", b"FINDING_SUPERSECRET"):
            self.assertNotIn(secret, preview.data)
        self.assertIn("default-src 'none'", preview.headers["Content-Security-Policy"])

        download = self.client.get(
            f"/assessments/{assessment_id}/reports/{report['id']}/download"
        )
        self.assertEqual(download.status_code, 200)
        self.assertIn("attachment", download.headers["Content-Disposition"])
        preview.close()
        download.close()

        other_client = self.app.test_client()
        self.authenticate_client(other_client, "report-other@example.test")
        with other_client.session_transaction() as browser_session:
            other_csrf_token = browser_session["_csrf_token"]
        self.assertEqual(other_client.get(preview_path).status_code, 404)
        self.assertEqual(
            other_client.post(
                f"/assessments/{assessment_id}/reports",
                data={"csrf_token": other_csrf_token},
            ).status_code,
            404,
        )
        report_path.unlink()
        self.assertEqual(self.client.get(preview_path).status_code, 404)

    def test_report_routes_require_csrf_and_reject_invalid_stored_paths(self):
        owner_id = self.authenticate_client(self.client, "report-path@example.test")
        repository: AssessmentRepository = self.app.extensions[
            "threatlens_online.assessment_repository"
        ]
        assessment_id = repository.create_assessment(
            owner_id, "Report path test", "path.example.test", "tcp"
        )
        self.assertEqual(
            self.client.post(f"/assessments/{assessment_id}/reports").status_code, 400
        )
        report_id = repository.add_report(owner_id, assessment_id, "html")
        repository.mark_report_generated(
            owner_id, assessment_id, report_id, "a" * 64 + ".html"
        )
        factory = self.app.extensions["threatlens_online.session_factory"]
        with factory() as db, db.begin():
            report = db.get(AssessmentReport, report_id)
            report.file_reference = "../outside.html"
        response = self.client.get(
            f"/assessments/{assessment_id}/reports/{report_id}/download"
        )
        self.assertEqual(response.status_code, 404)

    def test_report_generation_failure_is_not_reported_as_success(self):
        owner_id = self.authenticate_client(self.client, "report-failure@example.test")
        repository: AssessmentRepository = self.app.extensions[
            "threatlens_online.assessment_repository"
        ]
        assessment_id = repository.create_assessment(
            owner_id, "Report failure", "failure.example.test", "tcp"
        )
        with patch(
            "threatlens_online.app.write_private_html_report",
            side_effect=OSError("test filesystem failure"),
        ):
            response = self.post_form(
                f"/assessments/{assessment_id}/reports", {}
            )
        self.assertEqual(response.status_code, 302)
        details = repository.get_assessment(owner_id, assessment_id)
        self.assertEqual(len(details["reports"]), 1)
        self.assertEqual(details["reports"][0]["status"], "failed")
        self.assertIsNone(details["reports"][0]["file_reference"])
        rendered = self.client.get(response.headers["Location"])
        self.assertIn(b"Report generation failed", rendered.data)
        self.assertNotIn(b"Download report", rendered.data)

    def test_all_new_modifying_routes_require_csrf(self):
        owner_id = self.authenticate_client(self.client, "csrf-manual@example.test")
        repository: AssessmentRepository = self.app.extensions[
            "threatlens_online.assessment_repository"
        ]
        assessment_id = repository.create_assessment(
            owner_id, "CSRF manual records", "csrf.example.test", "combined"
        )
        finding_id = repository.add_finding(
            owner_id,
            assessment_id,
            "Existing finding",
            "Stored for CSRF checks.",
            "low",
            "Review.",
            "csrf.example.test",
        )
        paths_and_data = (
            (f"/assessments/{assessment_id}/tcp-observations", {"port": "443"}),
            (
                f"/assessments/{assessment_id}/web-observations",
                {"target_url": "https://csrf.example.test/"},
            ),
            (f"/assessments/{assessment_id}/status", {"status": "completed"}),
            (f"/assessments/{assessment_id}/findings/new", {"title": "No CSRF"}),
            (
                f"/assessments/{assessment_id}/findings/{finding_id}/edit",
                {"title": "No CSRF"},
            ),
            (
                f"/assessments/{assessment_id}/findings/{finding_id}/delete",
                {},
            ),
            (f"/assessments/{assessment_id}/reports", {}),
        )
        for path, data in paths_and_data:
            with self.subTest(path=path):
                self.assertEqual(self.client.post(path, data=data).status_code, 400)
        persisted = repository.get_assessment(owner_id, assessment_id)
        self.assertEqual(persisted["assessment"]["status"], "draft")
        self.assertEqual(len(persisted["findings"]), 1)
        self.assertEqual(persisted["tcp_results"], [])
        self.assertEqual(persisted["web_results"], [])
        self.assertEqual(persisted["reports"], [])

    def test_synthetic_dashboard_fixture_is_labelled_and_escaped(self):
        self.register()
        self.login()
        account = self.user()
        snapshot = DashboardSnapshot(
            is_demo=True,
            assessment_count=2,
            latest_activity="November 21, 2026",
            finding_counts=FindingCounts(critical=1, high=2, medium=3, low=4),
            recent_activity=(
                AssessmentActivity(
                    name="<script>alert(1)</script>",
                    status="completed",
                    completed_at="November 21, 2026",
                    findings_count=10,
                ),
            ),
        )
        requested_user_ids = []

        def provide_dashboard(user_id):
            requested_user_ids.append(user_id)
            return snapshot

        self.app.extensions[
            "threatlens_online.dashboard_snapshot_provider"
        ] = provide_dashboard

        response = self.client.get("/dashboard")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(requested_user_ids, [account.id])
        self.assertIn(b"DEMO DATA", response.data)
        self.assertGreaterEqual(response.data.count(b"DEMO DATA"), 8)
        self.assertIn(b"Illustrative records only", response.data)
        self.assertIn(b"Synthetic example count.", response.data)
        self.assertIn(b"10 findings", response.data)
        self.assertIn(b"&lt;script&gt;alert(1)&lt;/script&gt;", response.data)
        self.assertNotIn(b"<script>alert(1)</script>", response.data)
        for count in (1, 2, 3, 4):
            with self.subTest(count=count):
                expected = (
                    rb'class="severity-count">\s*'
                    + str(count).encode()
                    + rb'\s*<span class="demo-inline">DEMO DATA'
                )
                self.assertRegex(response.data, expected)

    def test_demo_dashboard_data_is_rejected_in_production(self):
        self.register()
        self.login()
        self.app.config["PRODUCTION"] = True
        self.app.extensions[
            "threatlens_online.dashboard_snapshot_provider"
        ] = lambda user_id: DashboardSnapshot(
            is_demo=True,
            assessment_count=0,
            latest_activity=None,
            finding_counts=FindingCounts(),
            recent_activity=(),
        )

        with self.assertRaisesRegex(RuntimeError, "available only in tests"):
            self.client.get("/dashboard")

    def test_navigation_placeholders_require_login_and_are_honest(self):
        sections = {
            "findings": b"Findings",
            "reports": b"Reports",
            "profile": b"Profile",
        }
        for section in sections:
            with self.subTest(section=section):
                self.assertEqual(
                    self.client.get(f"/features/{section}").status_code,
                    302,
                )

        self.register()
        self.login()
        for section, label in sections.items():
            with self.subTest(section=section):
                response = self.client.get(f"/features/{section}")
                self.assertEqual(response.status_code, 200)
                self.assertIn(b"Coming soon", response.data)
                self.assertIn(label, response.data)
        assessments = self.client.get("/features/assessments")
        self.assertEqual(assessments.status_code, 302)
        self.assertIn("/assessments", assessments.headers["Location"])
        self.assertEqual(self.client.get("/features/administration").status_code, 404)

    def test_csrf_protects_every_state_changing_route(self):
        self.client.get("/register")
        requests = (
            ("/register", {}),
            ("/login", {}),
            ("/resend-verification", {}),
            ("/password-reset", {}),
            ("/password-reset/confirm", {}),
            ("/verify-email", {}),
            ("/logout", {}),
            ("/assessments/new", {}),
        )
        for path, data in requests:
            with self.subTest(path=path):
                response = self.client.post(path, data=data)
                self.assertEqual(response.status_code, 400)

    def test_operator_command_promotes_an_existing_account(self):
        self.register()
        runner = self.app.test_cli_runner()
        result = runner.invoke(
            args=["promote-admin"],
            input="avery@example.test\ny\n",
        )

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.user().role, UserRole.ADMINISTRATOR.value)
        self.login()
        self.assertEqual(self.client.get("/admin").status_code, 200)
        self.assertIn(b"Administration", self.client.get("/dashboard").data)

    def test_csrf_and_secure_cookie_configuration(self):
        self.client.get("/register")
        rejected = self.client.post(
            "/register",
            data={
                "full_name": "Avery Example",
                "email": "avery@example.test",
                "password": "Correct Horse Battery 7!",
            },
        )
        self.assertEqual(rejected.status_code, 400)

        production_url = "postgresql://test:test@localhost/threatlens_test"
        with patch.dict(
            os.environ,
            {
                "THREATLENS_ONLINE_ENV": "production",
                "DATABASE_URL": production_url,
                "THREATLENS_ONLINE_SECRET_KEY": "qG8mL2pR9xV4bN7cD1fH6jK3wT5yA0sE8uI2oP4zM6n",
                "THREATLENS_ONLINE_PUBLIC_URL": "https://online.example.test",
                "THREATLENS_ONLINE_SMTP_HOST": "smtp.example.test",
                "THREATLENS_ONLINE_SMTP_USERNAME": "test-user",
                "THREATLENS_ONLINE_SMTP_PASSWORD": "test-password",
                "THREATLENS_ONLINE_SMTP_SENDER": "noreply@example.test",
                "THREATLENS_ONLINE_SMTP_TLS_MODE": "starttls",
            },
        ):
            production_app = create_app()
        self.addCleanup(
            production_app.extensions["threatlens_online.engine"].dispose
        )
        self.assertTrue(production_app.config["SESSION_COOKIE_SECURE"])
        self.assertTrue(production_app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(production_app.config["SESSION_COOKIE_SAMESITE"], "Lax")
        self.assertEqual(
            production_app.config["SESSION_COOKIE_NAME"],
            "threatlens_online_session",
        )
        self.assertIn("sslmode=verify-full", production_app.config["DATABASE_URL"])

    def test_production_database_configuration_requires_postgresql(self):
        with patch.dict(os.environ, {"DATABASE_URL": ""}):
            with self.assertRaisesRegex(RuntimeError, "DATABASE_URL"):
                database_url(production=True)
        with patch.dict(os.environ, {"DATABASE_URL": "sqlite:///not-online.sqlite"}):
            with self.assertRaisesRegex(RuntimeError, "PostgreSQL"):
                database_url(production=True)
        with self.assertRaisesRegex(RuntimeError, "verify-full"):
            normalize_postgresql_url(
                "postgresql://test:test@localhost/threatlens_test?sslmode=disable"
            )

    def test_smtp_tls_mode_is_configurable_and_production_rejects_none(self):
        with patch.dict(
            os.environ,
            {"THREATLENS_ONLINE_SMTP_TLS_MODE": "none"},
        ):
            self.assertEqual(smtp_tls_mode(production=False), "none")
            with self.assertRaisesRegex(RuntimeError, "TLS is required"):
                smtp_tls_mode(production=True)
        with patch.dict(
            os.environ,
            {"THREATLENS_ONLINE_SMTP_TLS_MODE": "ssl"},
        ):
            self.assertEqual(smtp_tls_mode(production=True), "ssl")
        with patch.dict(
            os.environ,
            {"THREATLENS_ONLINE_SMTP_TLS_MODE": "invalid"},
        ):
            with self.assertRaisesRegex(RuntimeError, "must be none"):
                smtp_tls_mode(production=False)

    def test_local_database_uses_its_own_sqlite_path(self):
        sqlite_path = Path(self.temp_dir.name) / "separate-online.sqlite3"
        with patch.dict(
            os.environ,
            {"THREATLENS_ONLINE_SQLITE_PATH": str(sqlite_path)},
        ):
            target = database_url(production=False)
        self.assertIn("separate-online.sqlite3", target)
        self.assertNotIn("cybersecurity_assessment.db", target)

    def test_production_requires_a_strong_explicit_session_secret(self):
        with patch.dict(os.environ, {"THREATLENS_ONLINE_SECRET_KEY": ""}):
            with self.assertRaisesRegex(RuntimeError, "must be configured"):
                secret_key(production=True)
        with patch.dict(
            os.environ,
            {"THREATLENS_ONLINE_SECRET_KEY": "too-short"},
        ):
            with self.assertRaisesRegex(RuntimeError, "high-entropy"):
                secret_key(production=True)
        with patch.dict(
            os.environ,
            {"THREATLENS_ONLINE_SECRET_KEY": "A" * 60},
        ):
            with self.assertRaisesRegex(RuntimeError, "high-entropy"):
                secret_key(production=True)
        with patch.dict(
            os.environ,
            {"THREATLENS_ONLINE_SECRET_KEY": "abcdefghijklmnop" * 3},
        ):
            with self.assertRaisesRegex(RuntimeError, "high-entropy"):
                secret_key(production=True)

    def test_migrations_upgrade_repeatably_and_downgrade_online_tables_only(self):
        database_path = Path(self.temp_dir.name) / "migration-test.sqlite3"
        environment = {
            "THREATLENS_ONLINE_ENV": "development",
            "FLASK_ENV": "development",
            "RENDER": "",
            "VERCEL": "",
            "DATABASE_URL": "",
            "THREATLENS_ONLINE_SQLITE_PATH": str(database_path),
        }
        config = Config(str(PROJECT_ROOT / "alembic-online.ini"))
        with patch.dict(os.environ, environment):
            command.upgrade(config, "head")
            command.upgrade(config, "head")
            connection = sqlite3.connect(database_path)
            try:
                tables = {
                    row[0]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
                self.assertTrue(
                    {
                        "online_users",
                        "online_sessions",
                        "email_verification_tokens",
                        "password_reset_tokens",
                        "online_rate_limit_buckets",
                        "alembic_version",
                        "online_assessments",
                        "online_tcp_results",
                        "online_web_results",
                        "online_findings",
                        "online_assessment_reports",
                    }.issubset(tables)
                )
                columns = {
                    row[1]
                    for row in connection.execute("PRAGMA table_info(online_sessions)")
                }
                self.assertIn("session_hash", columns)
                self.assertNotIn("session_id", columns)
                assessment_columns = {
                    row[1]
                    for row in connection.execute(
                        "PRAGMA table_info(online_assessments)"
                    )
                }
                self.assertIn("status_updated_at", assessment_columns)
                self.assertIn(
                    "source",
                    {
                        row[1]
                        for row in connection.execute(
                            "PRAGMA table_info(online_tcp_results)"
                        )
                    },
                )
                web_columns = {
                    row[1]
                    for row in connection.execute(
                        "PRAGMA table_info(online_web_results)"
                    )
                }
                self.assertTrue(
                    {
                        "target_url",
                        "http_status",
                        "observed_headers",
                        "tls_observation",
                        "source",
                    }.issubset(web_columns)
                )
            finally:
                connection.close()
            command.downgrade(config, "0001_online_users")
            connection = sqlite3.connect(database_path)
            try:
                tables = {
                    row[0]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
            finally:
                connection.close()
            self.assertIn("online_users", tables)
            self.assertNotIn("password_reset_tokens", tables)
            self.assertNotIn("online_sessions", tables)
            self.assertNotIn("online_assessments", tables)
            self.assertNotIn("online_tcp_results", tables)
            self.assertNotIn("online_web_results", tables)
            self.assertNotIn("online_findings", tables)
            self.assertNotIn("online_assessment_reports", tables)
            self.assertNotEqual(
                database_path.resolve(),
                (PROJECT_ROOT / "data" / "cybersecurity_assessment.db").resolve(),
            )

    def test_manual_results_migration_preserves_existing_online_records(self):
        database_path = Path(self.temp_dir.name) / "migration-preserve.sqlite3"
        environment = {
            "THREATLENS_ONLINE_ENV": "development",
            "FLASK_ENV": "development",
            "RENDER": "",
            "VERCEL": "",
            "DATABASE_URL": "",
            "THREATLENS_ONLINE_SQLITE_PATH": str(database_path),
        }
        config = Config(str(PROJECT_ROOT / "alembic-online.ini"))
        with patch.dict(os.environ, environment):
            command.upgrade(config, "0004_online_assessment_records")
            connection = sqlite3.connect(database_path)
            try:
                cursor = connection.execute(
                    "INSERT INTO online_users "
                    "(full_name, email, password_hash, role, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        "Existing User",
                        "existing@example.test",
                        "existing-password-hash",
                        "user",
                        "2026-01-02 03:04:05",
                    ),
                )
                user_id = cursor.lastrowid
                assessment_id = str(uuid.uuid4())
                connection.execute(
                    "INSERT INTO online_assessments "
                    "(id, owner_user_id, title, target, assessment_type, status, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        assessment_id,
                        user_id,
                        "Existing assessment",
                        "existing.example.test",
                        "combined",
                        "running",
                        "2026-01-02 03:04:05",
                    ),
                )
                connection.execute(
                    "INSERT INTO online_tcp_results "
                    "(assessment_id, port, port_state, service_name, observed_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        assessment_id,
                        443,
                        "open",
                        "https",
                        "2026-01-02 03:04:05",
                    ),
                )
                connection.execute(
                    "INSERT INTO online_web_results "
                    "(assessment_id, check_name, result_status, severity, recommendation, observed_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        assessment_id,
                        "existing check",
                        "warning",
                        "high",
                        "Existing recommendation",
                        "2026-01-02 03:04:05",
                    ),
                )
                connection.commit()
            finally:
                connection.close()

            command.upgrade(config, "head")
            connection = sqlite3.connect(database_path)
            try:
                assessment = connection.execute(
                    "SELECT title, status FROM online_assessments WHERE id = ?",
                    (assessment_id,),
                ).fetchone()
                self.assertEqual(assessment, ("Existing assessment", "running"))
                tcp = connection.execute(
                    "SELECT port, source FROM online_tcp_results WHERE assessment_id = ?",
                    (assessment_id,),
                ).fetchone()
                self.assertEqual(tcp, (443, "manual"))
                web = connection.execute(
                    "SELECT check_name, target_url, http_status, source "
                    "FROM online_web_results WHERE assessment_id = ?",
                    (assessment_id,),
                ).fetchone()
                self.assertEqual(
                    web,
                    ("existing check", None, None, "manual"),
                )
            finally:
                connection.close()

    def test_online_routes_manage_records_without_exposing_scan_execution(self):
        paths = {rule.rule for rule in self.app.url_map.iter_rules()}
        self.assertIn("/assessments", paths)
        self.assertIn("/assessments/new", paths)
        self.assertIn("/assessments/<assessment_id>", paths)
        self.assertFalse(any("scan" in path.casefold() for path in paths))
        self.assertFalse(any("execute" in path.casefold() for path in paths))
        self.assertNotIn("cyber_assessment.assessment_runner", self.app.extensions)

    def test_duplicate_email_classifier_does_not_match_unrelated_constraints(self):
        class FakePostgresIntegrityError(Exception):
            sqlstate = "23505"
            diag = type(
                "Diagnostic",
                (),
                {"constraint_name": "uq_unrelated_constraint"},
            )()

        unrelated = IntegrityError("statement", {}, FakePostgresIntegrityError())
        self.assertFalse(is_duplicate_email_error(unrelated))


if __name__ == "__main__":
    unittest.main()
