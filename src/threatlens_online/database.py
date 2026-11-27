"""Database connections and duplicate-email classification for ThreatLens Online."""

from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import uuid
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import create_engine, event, func, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from .dashboard import (
    AssessmentActivity,
    DashboardSnapshot,
    FindingCounts,
)
from .models import (
    AssessmentFinding,
    AssessmentReport,
    OnlineAssessment,
    TCPAssessmentResult,
    User,
    WebAssessmentResult,
    utc_now,
)


_SEVERITIES = {"informational", "low", "medium", "high", "critical"}
_ASSESSMENT_TYPES = {"tcp", "web", "combined"}
_WEB_RESULT_STATUSES = {"pass", "fail", "warning", "info", "not_applicable", "unknown"}
_FINDING_STATUSES = {"open", "in_progress", "resolved", "accepted"}
_REPORT_FORMATS = {"json", "html"}
_MAX_EVIDENCE_BYTES = 16 * 1024
_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_WEB_URL_SCHEMES = {"http", "https"}
_TLS_OBSERVATIONS = {
    "verified",
    "failed",
    "not_checked",
    "not_applicable",
    "unknown",
}
_SECURITY_HEADER_NAMES = {
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
}
_EDITABLE_ASSESSMENT_STATUSES = {"draft", "in_progress", "completed", "failed"}
_REPORT_REFERENCE = re.compile(r"^[a-f0-9]{64}\.html$")


def create_database_engine(database_url: str, *, testing: bool = False) -> Engine:
    options: dict[str, Any] = {"pool_pre_ping": True}
    if database_url.startswith("sqlite:"):
        options["connect_args"] = {"check_same_thread": False, "timeout": 5}
    if testing:
        options["pool_size"] = 1
        options["max_overflow"] = 0
    engine = create_engine(database_url, **options)

    if engine.dialect.name == "sqlite":
        @event.listens_for(engine, "connect")
        def _enable_foreign_keys(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA foreign_keys=ON")
            finally:
                cursor.close()

    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False)


def is_duplicate_email_error(error: IntegrityError) -> bool:
    """Recognize only this app's email uniqueness violation."""
    original = error.orig
    if isinstance(original, sqlite3.IntegrityError):
        return (
            str(original).casefold()
            == "unique constraint failed: online_users.email"
        )
    if getattr(original, "sqlstate", None) != "23505":
        return False
    diagnostic = getattr(original, "diag", None)
    return (
        getattr(diagnostic, "constraint_name", None)
        == "uq_threatlens_online_users_email"
    )


class AssessmentRepository:
    """Persistence API for Online-owned assessment records and stored results."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    @staticmethod
    def _required_text(value: object, label: str, max_length: int) -> str:
        if not isinstance(value, str):
            raise ValueError(f"{label} must be text.")
        cleaned = value.strip()
        if not cleaned or len(cleaned) > max_length:
            raise ValueError(f"{label} must be between 1 and {max_length} characters.")
        if any(ord(character) < 32 or ord(character) == 127 for character in cleaned):
            raise ValueError(f"{label} contains unsupported control characters.")
        return cleaned

    @staticmethod
    def _optional_text(value: object, label: str, max_length: int) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError(f"{label} must be text.")
        cleaned = value.strip()
        if len(cleaned) > max_length:
            raise ValueError(f"{label} must not exceed {max_length} characters.")
        if any(ord(character) < 32 and character not in "\t\n\r" for character in cleaned):
            raise ValueError(f"{label} contains unsupported control characters.")
        return cleaned or None

    @staticmethod
    def _evidence(value: object) -> dict[str, object] | None:
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ValueError("Evidence must be a JSON object.")
        try:
            serialized = json.dumps(value, ensure_ascii=True, separators=(",", ":"))
        except (TypeError, ValueError) as error:
            raise ValueError("Evidence must contain JSON-compatible values.") from error
        if len(serialized.encode("utf-8")) > _MAX_EVIDENCE_BYTES:
            raise ValueError("Evidence must not exceed 16 KiB.")
        return value

    @classmethod
    def _target(cls, value: object) -> str:
        target = cls._required_text(value, "Target", 253)
        if any(character in target for character in "/\\@?#%") or any(
            character.isspace() for character in target
        ):
            raise ValueError("Target must be an IP address or hostname, not a URL.")
        try:
            return str(ipaddress.ip_address(target))
        except ValueError:
            try:
                hostname = target.rstrip(".").encode("idna").decode("ascii").lower()
            except UnicodeError as error:
                raise ValueError("Target hostname is not valid.") from error
            labels = hostname.split(".")
            if (
                not hostname
                or len(hostname) > 253
                or any(not _HOST_LABEL.fullmatch(label) for label in labels)
            ):
                raise ValueError("Target must be an IP address or hostname.")
            return hostname

    @classmethod
    def validate_web_url(cls, value: object) -> str:
        target_url = cls._required_text(value, "Target URL", 2048)
        if any(character.isspace() or ord(character) < 32 for character in target_url):
            raise ValueError("Target URL contains unsupported whitespace.")
        if "\\" in target_url:
            raise ValueError("Target URL is not valid.")
        try:
            parsed = urlsplit(target_url)
            port = parsed.port
        except ValueError as error:
            raise ValueError("Target URL is not valid.") from error
        if (
            parsed.scheme.lower() not in _WEB_URL_SCHEMES
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "Enter an HTTP or HTTPS URL without credentials, query strings, or fragments."
            )
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("Target URL port must be from 1 to 65535.")
        hostname = parsed.hostname
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            try:
                ascii_hostname = hostname.rstrip(".").encode("idna").decode("ascii")
            except UnicodeError as error:
                raise ValueError("Target URL hostname is not valid.") from error
            if (
                not ascii_hostname
                or len(ascii_hostname) > 253
                or any(
                    not _HOST_LABEL.fullmatch(label)
                    for label in ascii_hostname.lower().split(".")
                )
            ):
                raise ValueError("Target URL hostname is not valid.")
        return target_url

    @staticmethod
    def _headers(value: object) -> dict[str, str] | None:
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ValueError("Observed headers must be a JSON object.")
        normalized: dict[str, str] = {}
        for name, header_value in value.items():
            if not isinstance(name, str) or name.casefold() not in _SECURITY_HEADER_NAMES:
                raise ValueError("Only supported security headers may be recorded.")
            if not isinstance(header_value, str) or len(header_value) > 2048:
                raise ValueError("Header values must be text of at most 2048 characters.")
            if any(
                (ord(character) < 32 and character != "\t")
                or ord(character) == 127
                for character in header_value
            ):
                raise ValueError("Header values contain unsupported control characters.")
            normalized[name.casefold()] = header_value
        AssessmentRepository._evidence(normalized)
        return normalized

    def create_assessment(
        self,
        owner_user_id: int,
        title: str,
        target: str,
        assessment_type: str,
    ) -> str:
        title = self._required_text(title, "Title", 120)
        target = self._target(target)
        if not isinstance(assessment_type, str) or assessment_type not in _ASSESSMENT_TYPES:
            raise ValueError("Assessment type is not supported.")
        assessment_id = str(uuid.uuid4())
        with self._session_factory() as db, db.begin():
            if db.get(User, owner_user_id) is None:
                raise ValueError("Assessment owner does not exist.")
            db.add(
                OnlineAssessment(
                    id=assessment_id,
                    owner_user_id=owner_user_id,
                    title=title,
                    target=target,
                    assessment_type=assessment_type,
                    status="draft",
                    status_updated_at=utc_now(),
                )
            )
        return assessment_id

    def add_tcp_result(
        self,
        owner_user_id: int,
        assessment_id: str,
        port: int,
        port_state: str,
        service_name: str | None = None,
        evidence: dict[str, object] | None = None,
        observed_at: datetime | None = None,
    ) -> int:
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Port must be an integer from 1 to 65535.")
        if not isinstance(port_state, str) or port_state not in {
            "open",
            "closed",
            "filtered_unknown",
        }:
            raise ValueError("TCP port state is not supported.")
        service_name = self._optional_text(service_name, "Service name", 120)
        evidence = self._evidence(evidence)
        with self._session_factory() as db, db.begin():
            self._require_owned_assessment(db, owner_user_id, assessment_id)
            result = TCPAssessmentResult(
                assessment_id=assessment_id,
                port=port,
                port_state=port_state,
                service_name=service_name,
                evidence=evidence,
                source="manual",
                observed_at=observed_at or utc_now(),
            )
            db.add(result)
            db.flush()
            return result.id

    def add_web_result(
        self,
        owner_user_id: int,
        assessment_id: str,
        check_name: str,
        result_status: str,
        severity: str,
        recommendation: str,
        evidence: dict[str, object] | None = None,
        observed_at: datetime | None = None,
        target_url: str | None = None,
        http_status: int | None = None,
        observed_headers: dict[str, str] | None = None,
        tls_observation: str | None = None,
    ) -> int:
        if not isinstance(result_status, str) or result_status not in _WEB_RESULT_STATUSES:
            raise ValueError("Web result status is not supported.")
        if not isinstance(severity, str) or severity not in _SEVERITIES:
            raise ValueError("Severity is not supported.")
        if target_url is not None:
            target_url = self.validate_web_url(target_url)
        if http_status is not None and (
            type(http_status) is not int or not 100 <= http_status <= 599
        ):
            raise ValueError("HTTP status must be an integer from 100 to 599.")
        if tls_observation is not None and (
            not isinstance(tls_observation, str)
            or tls_observation not in _TLS_OBSERVATIONS
        ):
            raise ValueError("TLS observation is not supported.")
        evidence = self._evidence(evidence)
        observed_headers = self._headers(observed_headers)
        with self._session_factory() as db, db.begin():
            self._require_owned_assessment(db, owner_user_id, assessment_id)
            result = WebAssessmentResult(
                assessment_id=assessment_id,
                target_url=target_url,
                check_name=self._required_text(check_name, "Check name", 120),
                result_status=result_status,
                severity=severity,
                http_status=http_status,
                observed_headers=observed_headers,
                tls_observation=tls_observation,
                evidence=evidence,
                recommendation=self._required_text(recommendation, "Recommendation", 10000),
                source="manual",
                observed_at=observed_at or utc_now(),
            )
            db.add(result)
            db.flush()
            return result.id

    def add_finding(
        self,
        owner_user_id: int,
        assessment_id: str,
        title: str,
        description: str,
        severity: str,
        recommendation: str,
        affected_component: str,
        evidence: dict[str, object] | None = None,
        status: str = "open",
    ) -> int:
        if not isinstance(severity, str) or severity not in _SEVERITIES:
            raise ValueError("Severity is not supported.")
        if not isinstance(status, str) or status not in _FINDING_STATUSES:
            raise ValueError("Finding status is not supported.")
        evidence = self._evidence(evidence)
        with self._session_factory() as db, db.begin():
            self._require_owned_assessment(db, owner_user_id, assessment_id)
            finding = AssessmentFinding(
                assessment_id=assessment_id,
                title=self._required_text(title, "Finding title", 180),
                description=self._required_text(description, "Description", 10000),
                severity=severity,
                evidence=evidence,
                recommendation=self._required_text(recommendation, "Recommendation", 10000),
                affected_component=self._required_text(
                    affected_component, "Affected component", 253
                ),
                status=status,
            )
            db.add(finding)
            db.flush()
            return finding.id

    def update_finding(
        self,
        owner_user_id: int,
        assessment_id: str,
        finding_id: int,
        title: str,
        description: str,
        severity: str,
        recommendation: str,
        affected_component: str,
        evidence: dict[str, object] | None = None,
        status: str = "open",
    ) -> None:
        if not isinstance(severity, str) or severity not in _SEVERITIES:
            raise ValueError("Severity is not supported.")
        if not isinstance(status, str) or status not in _FINDING_STATUSES:
            raise ValueError("Finding status is not supported.")
        evidence = self._evidence(evidence)
        with self._session_factory() as db, db.begin():
            finding = db.scalar(
                select(AssessmentFinding)
                .join(OnlineAssessment)
                .where(
                    AssessmentFinding.id == finding_id,
                    AssessmentFinding.assessment_id == assessment_id,
                    OnlineAssessment.owner_user_id == owner_user_id,
                )
            )
            if finding is None:
                raise LookupError("Finding not found.")
            finding.title = self._required_text(title, "Finding title", 180)
            finding.description = self._required_text(
                description, "Description", 10000
            )
            finding.severity = severity
            finding.recommendation = self._required_text(
                recommendation, "Recommendation", 10000
            )
            finding.affected_component = self._required_text(
                affected_component, "Affected component", 253
            )
            finding.evidence = evidence
            finding.status = status

    def delete_finding(
        self, owner_user_id: int, assessment_id: str, finding_id: int
    ) -> None:
        with self._session_factory() as db, db.begin():
            finding = db.scalar(
                select(AssessmentFinding)
                .join(OnlineAssessment)
                .where(
                    AssessmentFinding.id == finding_id,
                    AssessmentFinding.assessment_id == assessment_id,
                    OnlineAssessment.owner_user_id == owner_user_id,
                )
            )
            if finding is None:
                raise LookupError("Finding not found.")
            db.delete(finding)

    def update_assessment_status(
        self, owner_user_id: int, assessment_id: str, status: str
    ) -> None:
        if not isinstance(status, str) or status not in _EDITABLE_ASSESSMENT_STATUSES:
            raise ValueError("Assessment status is not supported.")
        now = utc_now()
        with self._session_factory() as db, db.begin():
            assessment = self._require_owned_assessment(
                db, owner_user_id, assessment_id
            )
            assessment.status = status
            assessment.status_updated_at = now
            if status == "in_progress":
                assessment.started_at = assessment.started_at or now
                assessment.completed_at = None
            elif status == "completed":
                assessment.completed_at = now
            else:
                assessment.completed_at = None

    def add_report(
        self,
        owner_user_id: int,
        assessment_id: str,
        report_format: str,
        status: str = "pending",
        file_reference: str | None = None,
    ) -> int:
        if not isinstance(report_format, str) or report_format not in _REPORT_FORMATS:
            raise ValueError("Report format is not supported.")
        if status != "pending":
            raise ValueError("New report records must begin in pending status.")
        if file_reference is not None:
            raise ValueError("A report file reference is set only after generation.")
        with self._session_factory() as db, db.begin():
            self._require_owned_assessment(db, owner_user_id, assessment_id)
            report = AssessmentReport(
                assessment_id=assessment_id,
                report_format=report_format,
                status=status,
                file_reference=file_reference,
            )
            db.add(report)
            db.flush()
            return report.id

    def mark_report_generated(
        self,
        owner_user_id: int,
        assessment_id: str,
        report_id: int,
        file_reference: str,
    ) -> None:
        if not isinstance(file_reference, str) or not _REPORT_REFERENCE.fullmatch(
            file_reference
        ):
            raise ValueError("Report file reference is not valid.")
        self._set_report_status(
            owner_user_id,
            assessment_id,
            report_id,
            "generated",
            file_reference,
        )

    def mark_report_failed(
        self, owner_user_id: int, assessment_id: str, report_id: int
    ) -> None:
        self._set_report_status(
            owner_user_id, assessment_id, report_id, "failed", None
        )

    def _set_report_status(
        self,
        owner_user_id: int,
        assessment_id: str,
        report_id: int,
        status: str,
        file_reference: str | None,
    ) -> None:
        with self._session_factory() as db, db.begin():
            report = db.scalar(
                select(AssessmentReport)
                .join(OnlineAssessment)
                .where(
                    AssessmentReport.id == report_id,
                    AssessmentReport.assessment_id == assessment_id,
                    OnlineAssessment.owner_user_id == owner_user_id,
                )
            )
            if report is None:
                raise LookupError("Report not found.")
            if report.status != "pending":
                raise ValueError("Only pending reports can be completed.")
            if status == "generated" and report.report_format != "html":
                raise ValueError("Only HTML reports can be marked as generated.")
            report.status = status
            report.file_reference = file_reference

    def get_report(
        self, owner_user_id: int, assessment_id: str, report_id: int
    ) -> dict[str, object] | None:
        with self._session_factory() as db:
            report = db.scalar(
                select(AssessmentReport)
                .join(OnlineAssessment)
                .where(
                    AssessmentReport.id == report_id,
                    AssessmentReport.assessment_id == assessment_id,
                    OnlineAssessment.owner_user_id == owner_user_id,
                )
            )
            return self._report_dict(report) if report is not None else None

    @staticmethod
    def _require_owned_assessment(
        db: Session, owner_user_id: int, assessment_id: str
    ) -> OnlineAssessment:
        assessment = db.scalar(
            select(OnlineAssessment).where(
                OnlineAssessment.id == assessment_id,
                OnlineAssessment.owner_user_id == owner_user_id,
            )
        )
        if assessment is None:
            raise LookupError("Assessment not found.")
        return assessment

    def list_assessments(self, owner_user_id: int) -> list[dict[str, object]]:
        with self._session_factory() as db:
            assessments = db.scalars(
                select(OnlineAssessment)
                .where(OnlineAssessment.owner_user_id == owner_user_id)
                .order_by(OnlineAssessment.created_at.desc(), OnlineAssessment.id)
            ).all()
            return [self._assessment_summary(item) for item in assessments]

    def get_assessment(
        self, owner_user_id: int, assessment_id: str
    ) -> dict[str, object] | None:
        with self._session_factory() as db:
            assessment = db.scalar(
                select(OnlineAssessment)
                .where(
                    OnlineAssessment.id == assessment_id,
                    OnlineAssessment.owner_user_id == owner_user_id,
                )
            )
            if assessment is None:
                return None
            tcp_results = db.scalars(
                select(TCPAssessmentResult)
                .join(OnlineAssessment)
                .where(
                    TCPAssessmentResult.assessment_id == assessment_id,
                    OnlineAssessment.owner_user_id == owner_user_id,
                )
                .order_by(TCPAssessmentResult.observed_at)
            ).all()
            web_results = db.scalars(
                select(WebAssessmentResult)
                .join(OnlineAssessment)
                .where(
                    WebAssessmentResult.assessment_id == assessment_id,
                    OnlineAssessment.owner_user_id == owner_user_id,
                )
                .order_by(WebAssessmentResult.observed_at)
            ).all()
            findings = db.scalars(
                select(AssessmentFinding)
                .join(OnlineAssessment)
                .where(
                    AssessmentFinding.assessment_id == assessment_id,
                    OnlineAssessment.owner_user_id == owner_user_id,
                )
                .order_by(AssessmentFinding.created_at)
            ).all()
            reports = db.scalars(
                select(AssessmentReport)
                .join(OnlineAssessment)
                .where(
                    AssessmentReport.assessment_id == assessment_id,
                    OnlineAssessment.owner_user_id == owner_user_id,
                )
                .order_by(AssessmentReport.created_at)
            ).all()
            return {
                "assessment": self._assessment_summary(assessment),
                "tcp_results": [self._tcp_result_dict(item) for item in tcp_results],
                "web_results": [self._web_result_dict(item) for item in web_results],
                "findings": [self._finding_dict(item) for item in findings],
                "reports": [self._report_dict(item) for item in reports],
            }

    def dashboard_snapshot(self, owner_user_id: int) -> DashboardSnapshot:
        with self._session_factory() as db:
            total = db.scalar(
                select(func.count(OnlineAssessment.id)).where(
                    OnlineAssessment.owner_user_id == owner_user_id
                )
            ) or 0
            completed = db.scalar(
                select(func.count(OnlineAssessment.id)).where(
                    OnlineAssessment.owner_user_id == owner_user_id,
                    OnlineAssessment.status == "completed",
                )
            ) or 0
            finding_total = db.scalar(
                select(func.count(AssessmentFinding.id))
                .join(OnlineAssessment)
                .where(OnlineAssessment.owner_user_id == owner_user_id)
            ) or 0
            severity_rows = db.execute(
                select(AssessmentFinding.severity, func.count(AssessmentFinding.id))
                .join(OnlineAssessment)
                .where(OnlineAssessment.owner_user_id == owner_user_id)
                .group_by(AssessmentFinding.severity)
            ).all()
            severity_counts = {severity: count for severity, count in severity_rows}
            recent = db.scalars(
                select(OnlineAssessment)
                .where(OnlineAssessment.owner_user_id == owner_user_id)
                .order_by(OnlineAssessment.created_at.desc(), OnlineAssessment.id)
                .limit(8)
            ).all()
            recent_ids = [item.id for item in recent]
            finding_counts_by_assessment: dict[str, int] = {}
            if recent_ids:
                finding_counts_by_assessment = {
                    assessment_id: count
                    for assessment_id, count in db.execute(
                        select(AssessmentFinding.assessment_id, func.count(AssessmentFinding.id))
                        .join(OnlineAssessment)
                        .where(
                            OnlineAssessment.owner_user_id == owner_user_id,
                            AssessmentFinding.assessment_id.in_(recent_ids),
                        )
                        .group_by(AssessmentFinding.assessment_id)
                    ).all()
                }

            recent_activity = tuple(
                AssessmentActivity(
                    name=item.title,
                    status=item.status,
                    completed_at=(item.completed_at or item.created_at).strftime(
                        "%B %d, %Y"
                    ),
                    findings_count=finding_counts_by_assessment.get(item.id, 0),
                    assessment_id=item.id,
                )
                for item in recent
            )
            latest = recent[0] if recent else None
            return DashboardSnapshot(
                is_demo=False,
                assessment_count=total,
                latest_activity=(
                    latest.created_at.strftime("%B %d, %Y") if latest else None
                ),
                finding_counts=FindingCounts(
                    informational=severity_counts.get("informational", 0),
                    critical=severity_counts.get("critical", 0),
                    high=severity_counts.get("high", 0),
                    medium=severity_counts.get("medium", 0),
                    low=severity_counts.get("low", 0),
                ),
                recent_activity=recent_activity,
                completed_assessment_count=completed,
                findings_count=finding_total,
            )

    @staticmethod
    def _assessment_summary(item: OnlineAssessment) -> dict[str, object]:
        return {
            "id": item.id,
            "owner_user_id": item.owner_user_id,
            "title": item.title,
            "target": item.target,
            "assessment_type": item.assessment_type,
            "status": item.status,
            "created_at": item.created_at,
            "status_updated_at": item.status_updated_at,
            "started_at": item.started_at,
            "completed_at": item.completed_at,
            "summary": item.summary,
        }

    @staticmethod
    def _tcp_result_dict(item: TCPAssessmentResult) -> dict[str, object]:
        return {
            "id": item.id,
            "port": item.port,
            "port_state": item.port_state,
            "service_name": item.service_name,
            "evidence": item.evidence,
            "source": item.source,
            "observed_at": item.observed_at,
        }

    @staticmethod
    def _web_result_dict(item: WebAssessmentResult) -> dict[str, object]:
        return {
            "id": item.id,
            "target_url": item.target_url,
            "check_name": item.check_name,
            "result_status": item.result_status,
            "severity": item.severity,
            "http_status": item.http_status,
            "observed_headers": item.observed_headers,
            "tls_observation": item.tls_observation,
            "evidence": item.evidence,
            "recommendation": item.recommendation,
            "source": item.source,
            "observed_at": item.observed_at,
        }

    @staticmethod
    def _finding_dict(item: AssessmentFinding) -> dict[str, object]:
        return {
            "id": item.id,
            "title": item.title,
            "description": item.description,
            "severity": item.severity,
            "evidence": item.evidence,
            "recommendation": item.recommendation,
            "affected_component": item.affected_component,
            "status": item.status,
            "created_at": item.created_at,
        }

    @staticmethod
    def _report_dict(item: AssessmentReport) -> dict[str, object]:
        return {
            "id": item.id,
            "report_format": item.report_format,
            "status": item.status,
            "created_at": item.created_at,
            "file_reference": item.file_reference,
        }
