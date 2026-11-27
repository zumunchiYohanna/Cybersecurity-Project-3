"""Add Online-owned assessment records and stored results."""

from alembic import op
import sqlalchemy as sa

revision = "0004_online_assessment_records"
down_revision = "0003_password_reset_tokens"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "online_assessments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("owner_user_id", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(length=120), nullable=False),
        sa.Column("target", sa.String(length=253), nullable=False),
        sa.Column("assessment_type", sa.String(length=24), nullable=False),
        sa.Column("status", sa.String(length=24), server_default="draft", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.CheckConstraint(
            "assessment_type IN ('tcp', 'web', 'combined')",
            name="ck_online_assessments_type",
        ),
        sa.CheckConstraint(
            "status IN ('draft', 'queued', 'running', 'completed', 'failed', 'cancelled')",
            name="ck_online_assessments_status",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"], ["online_users.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_online_assessments_owner_created",
        "online_assessments",
        ["owner_user_id", "created_at"],
    )

    op.create_table(
        "online_tcp_results",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("assessment_id", sa.String(length=36), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("port_state", sa.String(length=24), nullable=False),
        sa.Column("service_name", sa.String(length=120), nullable=True),
        sa.Column("evidence", sa.JSON(), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("port BETWEEN 1 AND 65535", name="ck_online_tcp_results_port"),
        sa.CheckConstraint(
            "port_state IN ('open', 'closed', 'filtered_unknown')",
            name="ck_online_tcp_results_state",
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["online_assessments.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_online_tcp_results_assessment",
        "online_tcp_results",
        ["assessment_id"],
    )

    op.create_table(
        "online_web_results",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("assessment_id", sa.String(length=36), nullable=False),
        sa.Column("check_name", sa.String(length=120), nullable=False),
        sa.Column("result_status", sa.String(length=24), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=True),
        sa.Column("recommendation", sa.Text(), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "result_status IN ('pass', 'fail', 'warning', 'info', 'not_applicable', 'unknown')",
            name="ck_online_web_results_status",
        ),
        sa.CheckConstraint(
            "severity IN ('informational', 'low', 'medium', 'high', 'critical')",
            name="ck_online_web_results_severity",
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["online_assessments.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_online_web_results_assessment",
        "online_web_results",
        ["assessment_id"],
    )

    op.create_table(
        "online_findings",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("assessment_id", sa.String(length=36), nullable=False),
        sa.Column("title", sa.String(length=180), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=True),
        sa.Column("recommendation", sa.Text(), nullable=False),
        sa.Column("affected_component", sa.String(length=253), nullable=False),
        sa.Column("status", sa.String(length=24), server_default="open", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "severity IN ('informational', 'low', 'medium', 'high', 'critical')",
            name="ck_online_findings_severity",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'in_progress', 'resolved', 'accepted')",
            name="ck_online_findings_status",
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["online_assessments.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_online_findings_assessment", "online_findings", ["assessment_id"]
    )
    op.create_index("ix_online_findings_severity", "online_findings", ["severity"])

    op.create_table(
        "online_assessment_reports",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("assessment_id", sa.String(length=36), nullable=False),
        sa.Column("report_format", sa.String(length=12), nullable=False),
        sa.Column("status", sa.String(length=24), server_default="pending", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("file_reference", sa.String(length=512), nullable=True),
        sa.CheckConstraint(
            "report_format IN ('json', 'html')",
            name="ck_online_assessment_reports_format",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'generated', 'failed')",
            name="ck_online_assessment_reports_status",
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["online_assessments.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_online_assessment_reports_assessment",
        "online_assessment_reports",
        ["assessment_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_online_assessment_reports_assessment",
        table_name="online_assessment_reports",
    )
    op.drop_table("online_assessment_reports")
    op.drop_index("ix_online_findings_severity", table_name="online_findings")
    op.drop_index("ix_online_findings_assessment", table_name="online_findings")
    op.drop_table("online_findings")
    op.drop_index(
        "ix_online_web_results_assessment", table_name="online_web_results"
    )
    op.drop_table("online_web_results")
    op.drop_index(
        "ix_online_tcp_results_assessment", table_name="online_tcp_results"
    )
    op.drop_table("online_tcp_results")
    op.drop_index(
        "ix_online_assessments_owner_created", table_name="online_assessments"
    )
    op.drop_table("online_assessments")
