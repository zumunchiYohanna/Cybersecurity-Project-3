"""ThreatLens Online account schema."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class UserRole(StrEnum):
    USER = "user"
    ADMINISTRATOR = "administrator"


class Base(DeclarativeBase):
    pass


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "online_users"
    __table_args__ = (
        UniqueConstraint("email", name="uq_threatlens_online_users_email"),
        CheckConstraint(
            "role IN ('user', 'administrator')",
            name="ck_threatlens_online_users_role",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    email_verified: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    role: Mapped[str] = mapped_column(
        String(32), nullable=False, default=UserRole.USER.value
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    assessments: Mapped[list[OnlineAssessment]] = relationship(
        back_populates="owner",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class OnlineAssessment(Base):
    __tablename__ = "online_assessments"
    __table_args__ = (
        CheckConstraint(
            "assessment_type IN ('tcp', 'web', 'combined')",
            name="ck_online_assessments_type",
        ),
        CheckConstraint(
            "status IN ('draft', 'in_progress', 'queued', 'running', 'completed', 'failed', 'cancelled')",
            name="ck_online_assessments_status",
        ),
        Index(
            "ix_online_assessments_owner_created",
            "owner_user_id",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner_user_id: Mapped[int] = mapped_column(
        ForeignKey("online_users.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(120), nullable=False)
    target: Mapped[str] = mapped_column(String(253), nullable=False)
    assessment_type: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="draft", server_default="draft"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    status_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    summary: Mapped[str | None] = mapped_column(Text)

    owner: Mapped[User] = relationship(back_populates="assessments")
    tcp_results: Mapped[list[TCPAssessmentResult]] = relationship(
        back_populates="assessment",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="TCPAssessmentResult.observed_at",
    )
    web_results: Mapped[list[WebAssessmentResult]] = relationship(
        back_populates="assessment",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="WebAssessmentResult.observed_at",
    )
    findings: Mapped[list[AssessmentFinding]] = relationship(
        back_populates="assessment",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="AssessmentFinding.created_at",
    )
    reports: Mapped[list[AssessmentReport]] = relationship(
        back_populates="assessment",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="AssessmentReport.created_at",
    )


class TCPAssessmentResult(Base):
    __tablename__ = "online_tcp_results"
    __table_args__ = (
        CheckConstraint("port BETWEEN 1 AND 65535", name="ck_online_tcp_results_port"),
        CheckConstraint(
            "port_state IN ('open', 'closed', 'filtered_unknown')",
            name="ck_online_tcp_results_state",
        ),
        CheckConstraint(
            "source IN ('manual')",
            name="ck_online_tcp_results_source",
        ),
        Index("ix_online_tcp_results_assessment", "assessment_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("online_assessments.id", ondelete="CASCADE"), nullable=False
    )
    port: Mapped[int] = mapped_column(nullable=False)
    port_state: Mapped[str] = mapped_column(String(24), nullable=False)
    service_name: Mapped[str | None] = mapped_column(String(120))
    evidence: Mapped[dict[str, object] | None] = mapped_column(JSON)
    source: Mapped[str] = mapped_column(
        String(16), nullable=False, default="manual", server_default="manual"
    )
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    assessment: Mapped[OnlineAssessment] = relationship(back_populates="tcp_results")


class WebAssessmentResult(Base):
    __tablename__ = "online_web_results"
    __table_args__ = (
        CheckConstraint(
            "result_status IN ('pass', 'fail', 'warning', 'info', 'not_applicable', 'unknown')",
            name="ck_online_web_results_status",
        ),
        CheckConstraint(
            "severity IN ('informational', 'low', 'medium', 'high', 'critical')",
            name="ck_online_web_results_severity",
        ),
        CheckConstraint(
            "http_status IS NULL OR http_status BETWEEN 100 AND 599",
            name="ck_online_web_results_http_status",
        ),
        CheckConstraint(
            "tls_observation IS NULL OR tls_observation IN "
            "('verified', 'failed', 'not_checked', 'not_applicable', 'unknown')",
            name="ck_online_web_results_tls",
        ),
        CheckConstraint(
            "source IN ('manual')",
            name="ck_online_web_results_source",
        ),
        Index("ix_online_web_results_assessment", "assessment_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("online_assessments.id", ondelete="CASCADE"), nullable=False
    )
    target_url: Mapped[str | None] = mapped_column(String(2048))
    check_name: Mapped[str] = mapped_column(String(120), nullable=False)
    result_status: Mapped[str] = mapped_column(String(24), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    http_status: Mapped[int | None] = mapped_column()
    observed_headers: Mapped[dict[str, str] | None] = mapped_column(JSON)
    tls_observation: Mapped[str | None] = mapped_column(String(24))
    evidence: Mapped[dict[str, object] | None] = mapped_column(JSON)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(
        String(16), nullable=False, default="manual", server_default="manual"
    )
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    assessment: Mapped[OnlineAssessment] = relationship(back_populates="web_results")


class AssessmentFinding(Base):
    __tablename__ = "online_findings"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('informational', 'low', 'medium', 'high', 'critical')",
            name="ck_online_findings_severity",
        ),
        CheckConstraint(
            "status IN ('open', 'in_progress', 'resolved', 'accepted')",
            name="ck_online_findings_status",
        ),
        Index("ix_online_findings_assessment", "assessment_id"),
        Index("ix_online_findings_severity", "severity"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("online_assessments.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    evidence: Mapped[dict[str, object] | None] = mapped_column(JSON)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    affected_component: Mapped[str] = mapped_column(String(253), nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="open", server_default="open"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    assessment: Mapped[OnlineAssessment] = relationship(back_populates="findings")


class AssessmentReport(Base):
    __tablename__ = "online_assessment_reports"
    __table_args__ = (
        CheckConstraint(
            "report_format IN ('json', 'html')",
            name="ck_online_assessment_reports_format",
        ),
        CheckConstraint(
            "status IN ('pending', 'generated', 'failed')",
            name="ck_online_assessment_reports_status",
        ),
        Index("ix_online_assessment_reports_assessment", "assessment_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("online_assessments.id", ondelete="CASCADE"), nullable=False
    )
    report_format: Mapped[str] = mapped_column(String(12), nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="pending", server_default="pending"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    file_reference: Mapped[str | None] = mapped_column(String(512))

    assessment: Mapped[OnlineAssessment] = relationship(back_populates="reports")


class OnlineSession(Base):
    __tablename__ = "online_sessions"

    session_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("online_users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)


class EmailVerificationToken(Base):
    __tablename__ = "email_verification_tokens"

    user_id: Mapped[int] = mapped_column(
        ForeignKey("online_users.id", ondelete="CASCADE"), primary_key=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    user_id: Mapped[int] = mapped_column(
        ForeignKey("online_users.id", ondelete="CASCADE"), primary_key=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)


class RateLimitBucket(Base):
    __tablename__ = "online_rate_limit_buckets"
    __table_args__ = (
        Index("ix_online_rate_limit_buckets_window_start", "window_start"),
    )

    scope: Mapped[str] = mapped_column(String(32), primary_key=True)
    key_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    window_start: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    attempts: Mapped[int] = mapped_column(nullable=False)
