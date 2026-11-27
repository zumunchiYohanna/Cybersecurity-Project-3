"""Flask factory for the separate ThreatLens Online account application."""

from __future__ import annotations

from datetime import timedelta
from email.message import EmailMessage
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import smtplib
import ssl
import time
from typing import Any

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerificationError
from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from .config import (
    PROJECT_ROOT,
    database_url,
    is_production_mode,
    is_strong_secret,
    normalize_postgresql_url,
    public_url,
    secret_key,
    smtp_tls_mode,
)
from .reporting import (
    private_report_path,
    render_assessment_html,
    write_private_html_report,
)
from .database import (
    AssessmentRepository,
    create_database_engine,
    is_duplicate_email_error,
    make_session_factory,
)
from .models import (
    Base,
    EmailVerificationToken,
    OnlineSession,
    PasswordResetToken,
    RateLimitBucket,
    User,
    UserRole,
)

_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_MAX_PASSWORD_CHARACTERS = 128
_EMAIL_VERIFICATION_LIFETIME = 24 * 60 * 60
_PASSWORD_RESET_LIFETIME = 60 * 60
_COMMON_PASSWORDS = {
    "password1234",
    "password123!",
    "qwerty123456",
    "letmein12345",
    "correcthorsebatterystaple",
}
_COMING_SOON_SECTIONS = {
    "assessments": "Assessments",
    "findings": "Findings",
    "reports": "Reports",
    "profile": "Profile",
}


class EmailDeliveryError(Exception):
    """Raised when an account verification message cannot be delivered."""


def password_is_valid(password: object) -> bool:
    if (
        not isinstance(password, str)
        or not 12 <= len(password) <= _MAX_PASSWORD_CHARACTERS
        or password.casefold() in _COMMON_PASSWORDS
    ):
        return False
    character_classes = (
        any(character.islower() for character in password),
        any(character.isupper() for character in password),
        any(character.isdigit() for character in password),
        any(not character.isalnum() for character in password),
    )
    return sum(character_classes) >= 3


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create an independent online app; never imports or invokes assessment code."""
    app = Flask(__name__, template_folder="templates", static_folder="static")
    production = is_production_mode()
    app.config.from_mapping(
        SECRET_KEY=secret_key(production=production),
        DATABASE_URL=database_url(production=production),
        PRODUCTION=production,
        TESTING=False,
        MAX_CONTENT_LENGTH=16 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=production,
        SESSION_COOKIE_NAME="threatlens_online_session",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        SESSION_REFRESH_EACH_REQUEST=False,
        ARGON2_TIME_COST=3,
        ARGON2_MEMORY_COST=65536,
        ARGON2_PARALLELISM=2,
        PUBLIC_URL=public_url(production=production),
        SMTP_HOST=os.environ.get("THREATLENS_ONLINE_SMTP_HOST", "").strip(),
        SMTP_PORT=int(
            os.environ.get(
                "THREATLENS_ONLINE_SMTP_PORT",
                "587" if production else "1025",
            )
        ),
        SMTP_TLS_MODE=smtp_tls_mode(production=production),
        SMTP_USERNAME=os.environ.get("THREATLENS_ONLINE_SMTP_USERNAME", ""),
        SMTP_PASSWORD=os.environ.get("THREATLENS_ONLINE_SMTP_PASSWORD", ""),
        SMTP_SENDER=os.environ.get("THREATLENS_ONLINE_SMTP_SENDER", "").strip(),
        ASSESSMENT_REPORT_DIRECTORY=(
            PROJECT_ROOT / "data" / "threatlens_online_reports"
        ),
    )
    if test_config:
        app.config.update(test_config)
    if app.config["PRODUCTION"] and not app.config["SESSION_COOKIE_SECURE"]:
        raise RuntimeError("Secure session cookies are required in production.")
    if not 1 <= app.config["SMTP_PORT"] <= 65535:
        raise RuntimeError("THREATLENS_ONLINE_SMTP_PORT must be between 1 and 65535.")
    if app.config["PRODUCTION"]:
        if not is_strong_secret(str(app.config["SECRET_KEY"])):
            raise RuntimeError(
                "A high-entropy session secret of at least 43 characters is required in production."
            )
        if not all(
            (
                app.config["SMTP_HOST"],
                app.config["SMTP_USERNAME"],
                app.config["SMTP_PASSWORD"],
                app.config["SMTP_SENDER"],
                app.config["SMTP_TLS_MODE"] != "none",
            )
        ):
            raise RuntimeError(
                "SMTP host, credentials, sender, and TLS must be configured in production."
            )
        if not app.config["PUBLIC_URL"].startswith("https://"):
            raise RuntimeError(
                "THREATLENS_ONLINE_PUBLIC_URL must use HTTPS in production."
            )
        app.config["DATABASE_URL"] = normalize_postgresql_url(
            app.config["DATABASE_URL"]
        )

    engine = create_database_engine(
        app.config["DATABASE_URL"],
        testing=app.config["TESTING"],
    )
    app.extensions["threatlens_online.engine"] = engine
    app.extensions["threatlens_online.session_factory"] = make_session_factory(engine)
    app.extensions["threatlens_online.password_hasher"] = PasswordHasher(
        time_cost=app.config["ARGON2_TIME_COST"],
        memory_cost=app.config["ARGON2_MEMORY_COST"],
        parallelism=app.config["ARGON2_PARALLELISM"],
        type=Type.ID,
    )
    hasher: PasswordHasher = app.extensions[
        "threatlens_online.password_hasher"
    ]
    app.extensions["threatlens_online.dummy_password_hash"] = hasher.hash(
        secrets.token_urlsafe(32)
    )

    if app.config["TESTING"] and app.config.get("CREATE_SCHEMA", True):
        Base.metadata.create_all(engine)

    def session_factory():
        return app.extensions["threatlens_online.session_factory"]

    assessment_repository = AssessmentRepository(session_factory())
    app.extensions["threatlens_online.assessment_repository"] = assessment_repository
    app.extensions[
        "threatlens_online.dashboard_snapshot_provider"
    ] = assessment_repository.dashboard_snapshot

    def consume_rate_limit(scope: str, key: str, limit: int, window: int) -> bool:
        now = int(time.time())
        window_start = now // window * window
        key_hash = hmac.new(
            str(app.config["SECRET_KEY"]).encode(),
            f"{scope}:{key}".encode(),
            hashlib.sha256,
        ).hexdigest()
        with session_factory()() as db, db.begin():
            db.execute(
                delete(RateLimitBucket).where(
                    RateLimitBucket.window_start < now - 24 * 60 * 60
                )
            )
            values = {
                "scope": scope,
                "key_hash": key_hash,
                "window_start": window_start,
                "attempts": 1,
            }
            if db.bind.dialect.name == "sqlite":
                statement = sqlite_insert(RateLimitBucket).values(**values)
            elif db.bind.dialect.name == "postgresql":
                statement = postgresql_insert(RateLimitBucket).values(**values)
            else:
                raise RuntimeError(
                    "ThreatLens Online rate limiting requires SQLite or PostgreSQL."
                )
            statement = statement.on_conflict_do_update(
                index_elements=[
                    RateLimitBucket.scope,
                    RateLimitBucket.key_hash,
                    RateLimitBucket.window_start,
                ],
                set_={"attempts": RateLimitBucket.attempts + 1},
            )
            db.execute(statement)
            attempts = db.scalar(
                select(RateLimitBucket.attempts).where(
                    RateLimitBucket.scope == scope,
                    RateLimitBucket.key_hash == key_hash,
                    RateLimitBucket.window_start == window_start,
                )
            )
        return attempts is not None and attempts <= limit

    def enforce_rate_limit(scope: str, key: str, limit: int, window: int) -> None:
        if not consume_rate_limit(scope, key, limit, window):
            abort(429, description="Too many requests. Please try again later.")

    def send_email(recipient: str, subject: str, body: str) -> None:
        test_sender = app.config.get("EMAIL_DELIVER")
        if app.config["TESTING"] and callable(test_sender):
            test_sender(recipient, subject, body)
            return
        username = app.config["SMTP_USERNAME"]
        password = app.config["SMTP_PASSWORD"]
        if not app.config["SMTP_HOST"] or not app.config["SMTP_SENDER"]:
            raise EmailDeliveryError("SMTP is not configured.")
        if bool(username) != bool(password):
            raise EmailDeliveryError("Both SMTP username and password are required.")

        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = app.config["SMTP_SENDER"]
        message["To"] = recipient
        message.set_content(body)
        try:
            if app.config["SMTP_TLS_MODE"] == "ssl":
                with smtplib.SMTP_SSL(
                    app.config["SMTP_HOST"],
                    app.config["SMTP_PORT"],
                    timeout=10,
                    context=ssl.create_default_context(),
                ) as smtp:
                    if username:
                        smtp.login(username, password)
                    smtp.send_message(message)
            else:
                with smtplib.SMTP(
                    app.config["SMTP_HOST"],
                    app.config["SMTP_PORT"],
                    timeout=10,
                ) as smtp:
                    if app.config["SMTP_TLS_MODE"] == "starttls":
                        smtp.starttls(context=ssl.create_default_context())
                    if username:
                        smtp.login(username, password)
                    smtp.send_message(message)
        except (OSError, smtplib.SMTPException) as error:
            raise EmailDeliveryError("SMTP could not deliver the message.") from error

    def send_verification_email(recipient: str, verification_url: str) -> None:
        send_email(
            recipient,
            "Verify your ThreatLens Online account",
            "Confirm your email address by opening this link:\n\n"
            f"{verification_url}\n\n"
            "This link expires in 24 hours. If you did not create this account, "
            "you can ignore this message.",
        )

    def send_password_reset_email(recipient: str, reset_url: str) -> None:
        send_email(
            recipient,
            "Reset your ThreatLens Online password",
            "Use this link to choose a new password:\n\n"
            f"{reset_url}\n\n"
            "This link expires in one hour. If you did not request a reset, "
            "you can ignore this message.",
        )

    def csrf_token() -> str:
        token = session.get("_csrf_token")
        if not isinstance(token, str):
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def load_authenticated_user() -> None:
        user_id = session.get("user_id")
        g.current_user = None
        session_id = session.get("session_id")
        if user_id is None:
            return
        if (
            not isinstance(user_id, int)
            or isinstance(user_id, bool)
            or not isinstance(session_id, str)
        ):
            session.clear()
            return
        now = int(time.time())
        session_hash = hashlib.sha256(session_id.encode()).hexdigest()
        with session_factory()() as db, db.begin():
            auth_session = db.get(OnlineSession, session_hash)
            if (
                auth_session is None
                or auth_session.user_id != user_id
                or auth_session.expires_at <= now
            ):
                if auth_session is not None and auth_session.expires_at <= now:
                    db.delete(auth_session)
                session.clear()
                return
            g.current_user = db.get(User, user_id)
            if g.current_user is None:
                db.delete(auth_session)
                session.clear()

    @app.before_request
    def enforce_csrf() -> None:
        if request.method != "POST":
            return
        expected = session.get("_csrf_token")
        supplied = request.form.get("csrf_token", "")
        if (
            not isinstance(expected, str)
            or not supplied
            or not hmac.compare_digest(expected, supplied)
        ):
            abort(400, description="The form could not be verified. Reload and retry.")

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
        )
        if request.endpoint == "assessment_report_preview":
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; "
                "form-action 'none'; frame-ancestors 'none'; base-uri 'none'; "
                "object-src 'none'"
            )
        if app.config["PRODUCTION"]:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    @app.errorhandler(IntegrityError)
    def database_integrity_error(_error):
        app.logger.error("ThreatLens Online database constraint rejected a request.")
        return render_template(
            "error.html",
            title="Request could not be completed",
            message="The request could not be saved. Please try again.",
            status_code=500,
        ), 500

    @app.route("/")
    def index():
        if g.current_user is None:
            return redirect(url_for("login"))
        return redirect(url_for("dashboard"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "GET":
            return render_template("register.html")

        remote_addr = request.remote_addr or "unknown"
        enforce_rate_limit("register_ip", remote_addr, limit=5, window=3600)
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().casefold()
        password = request.form.get("password", "")
        if email:
            enforce_rate_limit(
                "register_email_ip",
                f"{remote_addr}:{email}",
                limit=3,
                window=3600,
            )
        if not full_name or len(full_name) > 120 or not full_name.isprintable():
            flash("Enter a valid name of 1 to 120 characters.", "error")
            return render_template("register.html"), 400
        if len(email) > 254 or not _EMAIL_PATTERN.fullmatch(email):
            flash("Enter a valid email address.", "error")
            return render_template("register.html"), 400
        if not password_is_valid(password):
            flash(
                "Use 12 to 128 characters with at least three character types; "
                "common passwords are not accepted.",
                "error",
            )
            return render_template("register.html"), 400

        user = User(
            full_name=full_name,
            email=email,
            password_hash=hasher.hash(password),
            role=UserRole.USER.value,
        )
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        verification_url = (
            f"{app.config['PUBLIC_URL']}{url_for('verify_email')}#token={token}"
        )
        try:
            with session_factory()() as db, db.begin():
                db.add(user)
                db.flush()
                db.add(
                    EmailVerificationToken(
                        user_id=user.id,
                        token_hash=token_hash,
                        expires_at=int(time.time()) + _EMAIL_VERIFICATION_LIFETIME,
                    )
                )
                send_verification_email(email, verification_url)
        except IntegrityError as error:
            if not is_duplicate_email_error(error):
                raise
            flash(
                "If the account can be created, a verification message will be sent.",
                "success",
            )
            return redirect(url_for("login"))
        except EmailDeliveryError:
            app.logger.error("ThreatLens Online could not send account verification.")
            flash(
                "The verification email could not be sent. Please try again later.",
                "error",
            )
            return render_template("register.html"), 503

        flash(
            "If the account can be created, a verification message will be sent.",
            "success",
        )
        return redirect(url_for("login"))

    @app.route("/resend-verification", methods=["GET", "POST"])
    def resend_verification():
        if request.method == "GET":
            return render_template("resend_verification.html")

        remote_addr = request.remote_addr or "unknown"
        enforce_rate_limit("resend_verification_ip", remote_addr, 5, 900)
        email = request.form.get("email", "").strip().casefold()
        if email:
            enforce_rate_limit(
                "resend_verification_email_ip",
                f"{remote_addr}:{email}",
                3,
                900,
            )
        if len(email) <= 254 and _EMAIL_PATTERN.fullmatch(email):
            try:
                with session_factory()() as db, db.begin():
                    user = db.scalar(
                        select(User)
                        .where(User.email == email)
                        .with_for_update()
                    )
                    if user is not None and not user.email_verified:
                        token = secrets.token_urlsafe(32)
                        db.execute(
                            delete(EmailVerificationToken).where(
                                EmailVerificationToken.user_id == user.id
                            )
                        )
                        db.add(
                            EmailVerificationToken(
                                user_id=user.id,
                                token_hash=hashlib.sha256(token.encode()).hexdigest(),
                                expires_at=int(time.time())
                                + _EMAIL_VERIFICATION_LIFETIME,
                            )
                        )
                        verification_url = (
                            f"{app.config['PUBLIC_URL']}"
                            f"{url_for('verify_email')}#token={token}"
                        )
                        send_verification_email(email, verification_url)
            except EmailDeliveryError:
                app.logger.error(
                    "ThreatLens Online could not resend account verification."
                )
        flash(
            "If the account needs verification, a message will be sent to that email.",
            "success",
        )
        return redirect(url_for("login"))

    @app.route("/password-reset", methods=["GET", "POST"])
    def password_reset_request():
        if request.method == "GET":
            return render_template("password_reset_request.html")

        remote_addr = request.remote_addr or "unknown"
        enforce_rate_limit("password_reset_ip", remote_addr, 5, 3600)
        email = request.form.get("email", "").strip().casefold()
        if email:
            enforce_rate_limit(
                "password_reset_email_ip",
                f"{remote_addr}:{email}",
                3,
                3600,
            )
        if len(email) <= 254 and _EMAIL_PATTERN.fullmatch(email):
            try:
                with session_factory()() as db, db.begin():
                    user = db.scalar(
                        select(User)
                        .where(User.email == email, User.email_verified.is_(True))
                        .with_for_update()
                    )
                    if user is not None:
                        token = secrets.token_urlsafe(32)
                        db.execute(
                            delete(PasswordResetToken).where(
                                PasswordResetToken.user_id == user.id
                            )
                        )
                        db.add(
                            PasswordResetToken(
                                user_id=user.id,
                                token_hash=hashlib.sha256(token.encode()).hexdigest(),
                                expires_at=int(time.time()) + _PASSWORD_RESET_LIFETIME,
                            )
                        )
                        reset_url = (
                            f"{app.config['PUBLIC_URL']}"
                            f"{url_for('password_reset_confirm')}#token={token}"
                        )
                        send_password_reset_email(email, reset_url)
            except EmailDeliveryError:
                app.logger.error("ThreatLens Online could not send a password reset.")
        flash(
            "If a verified account exists for that email, a reset message will be sent.",
            "success",
        )
        return redirect(url_for("login"))

    @app.route("/password-reset/confirm", methods=["GET", "POST"])
    def password_reset_confirm():
        enforce_rate_limit(
            "password_reset_confirm_ip",
            request.remote_addr or "unknown",
            30,
            900,
        )
        if request.method == "GET":
            return render_template("password_reset_confirm.html", token="")

        token = request.form.get("token", "")
        if not isinstance(token, str) or not token or len(token) > 128:
            abort(400, description="The password reset link is invalid or expired.")
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with session_factory()() as db:
            reset_token = db.scalar(
                select(PasswordResetToken).where(
                    PasswordResetToken.token_hash == token_hash,
                    PasswordResetToken.expires_at > int(time.time()),
                )
            )
        if reset_token is None:
            abort(400, description="The password reset link is invalid or expired.")
        password = request.form.get("password", "")
        if not password_is_valid(password):
            flash(
                "Use 12 to 128 characters with at least three character types; "
                "common passwords are not accepted.",
                "error",
            )
            return render_template(
                "password_reset_confirm.html",
                token=token,
            ), 400

        with session_factory()() as db, db.begin():
            reset_token = db.scalar(
                select(PasswordResetToken)
                .where(
                    PasswordResetToken.token_hash == token_hash,
                    PasswordResetToken.expires_at > int(time.time()),
                )
                .with_for_update()
            )
            if reset_token is None:
                abort(400, description="The password reset link is invalid or expired.")
            user = db.get(User, reset_token.user_id)
            if user is None:
                abort(400, description="The password reset link is invalid or expired.")
            user.password_hash = hasher.hash(password)
            db.delete(reset_token)
            db.execute(
                delete(OnlineSession).where(OnlineSession.user_id == user.id)
            )
        session.clear()
        flash("Your password has been reset. Sign in with the new password.", "success")
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_template("login.html")

        email = request.form.get("email", "").strip().casefold()
        password = request.form.get("password", "")
        remote_addr = request.remote_addr or "unknown"
        enforce_rate_limit("login_ip", remote_addr, limit=20, window=900)
        enforce_rate_limit(
            "login_email_ip",
            f"{remote_addr}:{email}",
            limit=10,
            window=900,
        )
        with session_factory()() as db:
            user = db.scalar(select(User).where(User.email == email))
            stored_hash = (
                user.password_hash
                if user
                else app.extensions["threatlens_online.dummy_password_hash"]
            )

        hasher: PasswordHasher = app.extensions[
            "threatlens_online.password_hasher"
        ]
        valid = False
        if isinstance(password, str):
            try:
                valid = hasher.verify(
                    stored_hash,
                    password if len(password) <= _MAX_PASSWORD_CHARACTERS else "",
                )
            except VerificationError:
                valid = False
        if not valid or user is None or len(password) > _MAX_PASSWORD_CHARACTERS:
            flash("Invalid email or password.", "error")
            return render_template("login.html"), 401
        if not user.email_verified:
            flash("Invalid email or password.", "error")
            return render_template("login.html"), 401

        if hasher.check_needs_rehash(stored_hash):
            with session_factory()() as db, db.begin():
                db.execute(
                    update(User)
                    .where(User.id == user.id)
                    .values(password_hash=hasher.hash(password))
                )
        session_id = secrets.token_urlsafe(32)
        expires_at = int(
            time.time() + app.config["PERMANENT_SESSION_LIFETIME"].total_seconds()
        )
        with session_factory()() as db, db.begin():
            db.execute(
                delete(OnlineSession).where(OnlineSession.expires_at <= int(time.time()))
            )
            db.add(
                OnlineSession(
                    session_hash=hashlib.sha256(session_id.encode()).hexdigest(),
                    user_id=user.id,
                    expires_at=expires_at,
                )
            )
        session.clear()
        session.permanent = True
        session["user_id"] = user.id
        session["session_id"] = session_id
        session["_csrf_token"] = secrets.token_urlsafe(32)
        flash("You are signed in.", "success")
        return redirect(url_for("dashboard"))

    @app.route("/verify-email", methods=["GET", "POST"])
    def verify_email():
        enforce_rate_limit(
            "verify_email_ip",
            request.remote_addr or "unknown",
            limit=30,
            window=900,
        )
        if request.method == "GET":
            return render_template("verify.html", token="")

        token = request.form.get("token", "")
        if not isinstance(token, str) or not token or len(token) > 128:
            abort(400, description="The verification link is invalid or expired.")
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with session_factory()() as db:
            verification = db.scalar(
                select(EmailVerificationToken).where(
                    EmailVerificationToken.token_hash == token_hash,
                    EmailVerificationToken.expires_at > int(time.time()),
                )
            )
        if verification is None:
            abort(400, description="The verification link is invalid or expired.")
        with session_factory()() as db, db.begin():
            verification = db.scalar(
                select(EmailVerificationToken)
                .where(
                    EmailVerificationToken.token_hash == token_hash,
                    EmailVerificationToken.expires_at > int(time.time()),
                )
                .with_for_update()
            )
            if verification is None:
                abort(400, description="The verification link is invalid or expired.")
            user = db.get(User, verification.user_id)
            if user is None:
                abort(400, description="The verification link is invalid or expired.")
            user.email_verified = True
            db.delete(verification)
        flash("Your email is verified. You can now sign in.", "success")
        return redirect(url_for("login"))

    @app.route("/logout", methods=["POST"])
    def logout():
        if g.current_user is None:
            abort(401)
        session_id = session.get("session_id")
        with session_factory()() as db, db.begin():
            session_hash = hashlib.sha256(session_id.encode()).hexdigest()
            active_session = db.get(OnlineSession, session_hash)
            if active_session is not None:
                db.delete(active_session)
        session.clear()
        session["_csrf_token"] = secrets.token_urlsafe(32)
        flash("You are signed out.", "success")
        return redirect(url_for("login"))

    @app.route("/dashboard")
    def dashboard():
        if g.current_user is None:
            return redirect(url_for("login"))
        snapshot = app.extensions["threatlens_online.dashboard_snapshot_provider"](
            g.current_user.id
        )
        if snapshot is not None and snapshot.is_demo and (
            app.config["PRODUCTION"] or not app.config["TESTING"]
        ):
            raise RuntimeError("Demo dashboard data is available only in tests.")
        return render_template(
            "dashboard.html",
            account=g.current_user,
            dashboard=snapshot,
        )

    @app.get("/assessments")
    def assessment_list():
        if g.current_user is None:
            return redirect(url_for("login"))
        assessments = assessment_repository.list_assessments(g.current_user.id)
        return render_template(
            "assessment_list.html",
            account=g.current_user,
            assessments=assessments,
        )

    @app.route("/assessments/new", methods=["GET", "POST"])
    def new_assessment():
        if g.current_user is None:
            return redirect(url_for("login"))
        error = None
        values = {
            "title": request.form.get("title", "") if request.method == "POST" else "",
            "target": request.form.get("target", "") if request.method == "POST" else "",
            "assessment_type": (
                request.form.get("assessment_type", "tcp")
                if request.method == "POST"
                else "tcp"
            ),
        }
        if request.method == "POST":
            try:
                assessment_id = assessment_repository.create_assessment(
                    owner_user_id=g.current_user.id,
                    title=values["title"],
                    target=values["target"],
                    assessment_type=values["assessment_type"],
                )
            except ValueError as exc:
                error = str(exc)
            else:
                flash(
                    "Draft saved. No assessment has been run and no target was contacted.",
                    "success",
                )
                return redirect(
                    url_for("assessment_detail", assessment_id=assessment_id)
                )
        return (
            render_template(
                "assessment_form.html",
                account=g.current_user,
                values=values,
                error=error,
            ),
            400 if error else 200,
        )

    @app.get("/assessments/<assessment_id>")
    def assessment_detail(assessment_id: str):
        if g.current_user is None:
            return redirect(url_for("login"))
        data = assessment_repository.get_assessment(
            g.current_user.id, assessment_id
        )
        if data is None:
            abort(404)
        return render_template(
            "assessment_detail.html",
            account=g.current_user,
            data=data,
        )

    def owned_assessment_or_404(assessment_id: str) -> dict[str, object]:
        data = assessment_repository.get_assessment(
            g.current_user.id, assessment_id
        )
        if data is None:
            abort(404)
        return data

    def manual_evidence() -> dict[str, object] | None:
        notes = request.form.get("evidence", "").strip()
        return {"notes": notes} if notes else None

    @app.post("/assessments/<assessment_id>/tcp-observations")
    def add_tcp_observation(assessment_id: str):
        if g.current_user is None:
            return redirect(url_for("login"))
        data = owned_assessment_or_404(assessment_id)
        assessment = data["assessment"]
        if assessment["assessment_type"] not in {"tcp", "combined"}:
            abort(400, description="TCP observations are not supported for this assessment type.")
        try:
            port_text = request.form.get("port", "")
            try:
                port = int(port_text)
            except ValueError as error:
                raise ValueError("Port must be an integer from 1 to 65535.") from error
            assessment_repository.add_tcp_result(
                owner_user_id=g.current_user.id,
                assessment_id=assessment_id,
                port=port,
                port_state=request.form.get("port_state", ""),
                service_name=request.form.get("service_name") or None,
                evidence=manual_evidence(),
            )
        except ValueError as error:
            flash(str(error), "error")
        else:
            flash("Manual TCP observation saved. No target was contacted.", "success")
        return redirect(url_for("assessment_detail", assessment_id=assessment_id))

    @app.post("/assessments/<assessment_id>/web-observations")
    def add_web_observation(assessment_id: str):
        if g.current_user is None:
            return redirect(url_for("login"))
        data = owned_assessment_or_404(assessment_id)
        assessment = data["assessment"]
        if assessment["assessment_type"] not in {"web", "combined"}:
            abort(400, description="Web observations are not supported for this assessment type.")
        try:
            target_url = request.form.get("target_url", "").strip()
            if not target_url:
                raise ValueError("Target URL is required.")
            status_text = request.form.get("http_status", "").strip()
            try:
                http_status = int(status_text) if status_text else None
            except ValueError as error:
                raise ValueError("HTTP status must be an integer from 100 to 599.") from error
            headers: dict[str, str] = {}
            for line in request.form.get("observed_headers", "").splitlines():
                if not line.strip():
                    continue
                name, separator, value = line.partition(":")
                if not separator:
                    raise ValueError("Enter each security header as Name: value.")
                name = name.strip().casefold()
                if name in headers:
                    raise ValueError("A security header may be entered only once.")
                headers[name] = value.strip()
            tls_observation = request.form.get("tls_observation", "").strip() or None
            assessment_repository.add_web_result(
                owner_user_id=g.current_user.id,
                assessment_id=assessment_id,
                target_url=target_url,
                check_name=request.form.get("check_name", ""),
                result_status=request.form.get("result_status", ""),
                severity=request.form.get("severity", ""),
                http_status=http_status,
                observed_headers=headers or None,
                tls_observation=tls_observation,
                evidence=manual_evidence(),
                recommendation=request.form.get("recommendation", ""),
            )
        except ValueError as error:
            flash(str(error), "error")
        else:
            flash("Manual web observation saved. No HTTP request was sent.", "success")
        return redirect(url_for("assessment_detail", assessment_id=assessment_id))

    @app.post("/assessments/<assessment_id>/status")
    def update_assessment_status(assessment_id: str):
        if g.current_user is None:
            return redirect(url_for("login"))
        owned_assessment_or_404(assessment_id)
        try:
            assessment_repository.update_assessment_status(
                g.current_user.id,
                assessment_id,
                request.form.get("status", ""),
            )
        except ValueError as error:
            flash(str(error), "error")
        else:
            flash("Assessment status updated.", "success")
        return redirect(url_for("assessment_detail", assessment_id=assessment_id))

    def finding_form_values() -> dict[str, str]:
        return {
            "title": request.form.get("title", ""),
            "description": request.form.get("description", ""),
            "severity": request.form.get("severity", "medium"),
            "affected_component": request.form.get("affected_component", ""),
            "evidence": request.form.get("evidence", ""),
            "recommendation": request.form.get("recommendation", ""),
            "status": request.form.get("status", "open"),
        }

    def finding_form_evidence(values: dict[str, str]) -> dict[str, object] | None:
        notes = values["evidence"].strip()
        return {"notes": notes} if notes else None

    @app.route(
        "/assessments/<assessment_id>/findings/new", methods=["GET", "POST"]
    )
    def new_finding(assessment_id: str):
        if g.current_user is None:
            return redirect(url_for("login"))
        owned_assessment_or_404(assessment_id)
        values = (
            finding_form_values()
            if request.method == "POST"
            else {
                "title": "",
                "description": "",
                "severity": "medium",
                "affected_component": "",
                "evidence": "",
                "recommendation": "",
                "status": "open",
            }
        )
        error = None
        if request.method == "POST":
            try:
                assessment_repository.add_finding(
                    owner_user_id=g.current_user.id,
                    assessment_id=assessment_id,
                    title=values["title"],
                    description=values["description"],
                    severity=values["severity"],
                    affected_component=values["affected_component"],
                    evidence=finding_form_evidence(values),
                    recommendation=values["recommendation"],
                    status=values["status"],
                )
            except ValueError as validation_error:
                error = str(validation_error)
            else:
                flash("Finding saved.", "success")
                return redirect(
                    url_for("assessment_detail", assessment_id=assessment_id)
                )
        return (
            render_template(
                "finding_form.html",
                account=g.current_user,
                assessment_id=assessment_id,
                values=values,
                error=error,
                heading="Add a finding",
                submit_label="Save finding",
            ),
            400 if error else 200,
        )

    @app.route(
        "/assessments/<assessment_id>/findings/<int:finding_id>/edit",
        methods=["GET", "POST"],
    )
    def edit_finding(assessment_id: str, finding_id: int):
        if g.current_user is None:
            return redirect(url_for("login"))
        data = owned_assessment_or_404(assessment_id)
        finding = next(
            (item for item in data["findings"] if item["id"] == finding_id),
            None,
        )
        if finding is None:
            abort(404)
        values = (
            finding_form_values()
            if request.method == "POST"
            else {
                "title": finding["title"],
                "description": finding["description"],
                "severity": finding["severity"],
                "affected_component": finding["affected_component"],
                "evidence": (
                    finding["evidence"].get("notes", "")
                    if finding["evidence"]
                    else ""
                ),
                "recommendation": finding["recommendation"],
                "status": finding["status"],
            }
        )
        error = None
        if request.method == "POST":
            try:
                assessment_repository.update_finding(
                    owner_user_id=g.current_user.id,
                    assessment_id=assessment_id,
                    finding_id=finding_id,
                    title=values["title"],
                    description=values["description"],
                    severity=values["severity"],
                    affected_component=values["affected_component"],
                    evidence=finding_form_evidence(values),
                    recommendation=values["recommendation"],
                    status=values["status"],
                )
            except LookupError:
                abort(404)
            except ValueError as validation_error:
                error = str(validation_error)
            else:
                flash("Finding updated.", "success")
                return redirect(
                    url_for("assessment_detail", assessment_id=assessment_id)
                )
        return (
            render_template(
                "finding_form.html",
                account=g.current_user,
                assessment_id=assessment_id,
                values=values,
                error=error,
                heading="Edit finding",
                submit_label="Update finding",
            ),
            400 if error else 200,
        )

    @app.route(
        "/assessments/<assessment_id>/findings/<int:finding_id>/delete",
        methods=["GET", "POST"],
    )
    def delete_finding(assessment_id: str, finding_id: int):
        if g.current_user is None:
            return redirect(url_for("login"))
        data = owned_assessment_or_404(assessment_id)
        finding = next(
            (item for item in data["findings"] if item["id"] == finding_id),
            None,
        )
        if finding is None:
            abort(404)
        if request.method == "GET":
            return render_template(
                "finding_delete.html",
                account=g.current_user,
                assessment_id=assessment_id,
                finding=finding,
            )
        try:
            assessment_repository.delete_finding(
                g.current_user.id, assessment_id, finding_id
            )
        except LookupError:
            abort(404)
        flash("Finding deleted.", "success")
        return redirect(url_for("assessment_detail", assessment_id=assessment_id))

    def report_storage_directory() -> Path:
        directory = Path(app.config["ASSESSMENT_REPORT_DIRECTORY"]).resolve()
        static_directory = Path(app.static_folder).resolve()
        if directory == static_directory or static_directory in directory.parents:
            raise RuntimeError(
                "Assessment reports must be stored outside the static directory."
            )
        return directory

    @app.post("/assessments/<assessment_id>/reports")
    def generate_assessment_report(assessment_id: str):
        if g.current_user is None:
            return redirect(url_for("login"))
        data = owned_assessment_or_404(assessment_id)
        report_id = None
        file_reference = None
        directory = report_storage_directory()
        try:
            report_id = assessment_repository.add_report(
                g.current_user.id, assessment_id, "html"
            )
            content = render_assessment_html(data)
            file_reference = write_private_html_report(directory, content)
            assessment_repository.mark_report_generated(
                g.current_user.id,
                assessment_id,
                report_id,
                file_reference,
            )
        except (OSError, ValueError, TypeError, SQLAlchemyError) as error:
            if file_reference is not None:
                try:
                    (directory / file_reference).unlink(missing_ok=True)
                except OSError as cleanup_error:
                    app.logger.error(
                        "ThreatLens Online report cleanup failed (%s).",
                        type(cleanup_error).__name__,
                    )
            if report_id is not None:
                try:
                    assessment_repository.mark_report_failed(
                        g.current_user.id, assessment_id, report_id
                    )
                except (LookupError, ValueError, SQLAlchemyError) as status_error:
                    app.logger.error(
                        "ThreatLens Online could not update failed report metadata (%s).",
                        type(status_error).__name__,
                    )
            app.logger.error(
                "ThreatLens Online report generation failed (%s).",
                type(error).__name__,
            )
            flash(
                "The report could not be generated. No report is available.",
                "error",
            )
        else:
            flash("Private HTML report generated from stored records.", "success")
        return redirect(url_for("assessment_detail", assessment_id=assessment_id))

    def owned_generated_report(
        assessment_id: str, report_id: int
    ) -> tuple[dict[str, object], Path]:
        if g.current_user is None:
            abort(401)
        report = assessment_repository.get_report(
            g.current_user.id, assessment_id, report_id
        )
        if report is None or report["status"] != "generated":
            abort(404)
        file_reference = report["file_reference"]
        if not isinstance(file_reference, str):
            abort(404)
        try:
            path = private_report_path(
                report_storage_directory(), file_reference
            )
        except (FileNotFoundError, ValueError):
            abort(404)
        return report, path

    @app.get(
        "/assessments/<assessment_id>/reports/<int:report_id>/preview"
    )
    def assessment_report_preview(assessment_id: str, report_id: int):
        if g.current_user is None:
            return redirect(url_for("login"))
        _, path = owned_generated_report(assessment_id, report_id)
        return send_file(
            path,
            mimetype="text/html",
            as_attachment=False,
            download_name="threatlens-assessment-report.html",
        )

    @app.get(
        "/assessments/<assessment_id>/reports/<int:report_id>/download"
    )
    def assessment_report_download(assessment_id: str, report_id: int):
        if g.current_user is None:
            return redirect(url_for("login"))
        _, path = owned_generated_report(assessment_id, report_id)
        return send_file(
            path,
            mimetype="text/html",
            as_attachment=True,
            download_name="threatlens-assessment-report.html",
        )

    @app.route("/features/<section>")
    def coming_soon(section: str):
        if g.current_user is None:
            return redirect(url_for("login"))
        feature_name = _COMING_SOON_SECTIONS.get(section)
        if feature_name is None:
            abort(404)
        if section == "assessments":
            return redirect(url_for("assessment_list"))
        return render_template("coming_soon.html", feature_name=feature_name)

    @app.route("/admin")
    def admin_dashboard():
        if g.current_user is None:
            return redirect(url_for("login"))
        if g.current_user.role != UserRole.ADMINISTRATOR.value:
            abort(403)
        return render_template("admin.html", account=g.current_user)

    @app.cli.command("promote-admin")
    def promote_admin():
        """Promote an existing account after explicit operator confirmation."""
        import click

        if app.config["PRODUCTION"]:
            raise click.ClickException(
                "Administrator promotion is restricted to local operation."
            )
        email = click.prompt("Account email to promote").strip().casefold()
        if not _EMAIL_PATTERN.fullmatch(email):
            raise click.ClickException("Enter a valid account email.")
        if not click.confirm(
            f"Grant Administrator access to {email}?", default=False
        ):
            raise click.ClickException("Administrator promotion cancelled.")
        with session_factory()() as db, db.begin():
            user = db.scalar(select(User).where(User.email == email))
            if user is None:
                raise click.ClickException("No account exists for that email.")
            if not user.email_verified:
                raise click.ClickException(
                    "The account must verify its email before promotion."
                )
            user.role = UserRole.ADMINISTRATOR.value
        click.echo("Administrator role granted.")

    return app
