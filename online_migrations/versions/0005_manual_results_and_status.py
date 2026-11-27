"""Extend Online records for manual results and report workflows."""

from alembic import op
import sqlalchemy as sa

revision = "0005_manual_results_and_status"
down_revision = "0004_online_assessment_records"
branch_labels = None
depends_on = None


_ASSESSMENT_STATUSES = (
    "'draft', 'in_progress', 'queued', 'running', "
    "'completed', 'failed', 'cancelled'"
)
_LEGACY_ASSESSMENT_STATUSES = (
    "'draft', 'queued', 'running', 'completed', 'failed', 'cancelled'"
)


def upgrade() -> None:
    with op.batch_alter_table("online_assessments") as batch_op:
        batch_op.drop_constraint("ck_online_assessments_status", type_="check")
        batch_op.create_check_constraint(
            "ck_online_assessments_status",
            f"status IN ({_ASSESSMENT_STATUSES})",
        )
        batch_op.add_column(
            sa.Column("status_updated_at", sa.DateTime(timezone=True), nullable=True)
        )

    with op.batch_alter_table("online_tcp_results") as batch_op:
        batch_op.add_column(
            sa.Column(
                "source",
                sa.String(length=16),
                server_default="manual",
                nullable=False,
            )
        )
        batch_op.create_check_constraint(
            "ck_online_tcp_results_source",
            "source IN ('manual')",
        )

    with op.batch_alter_table("online_web_results") as batch_op:
        batch_op.add_column(
            sa.Column("target_url", sa.String(length=2048), nullable=True)
        )
        batch_op.add_column(sa.Column("http_status", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("observed_headers", sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column("tls_observation", sa.String(length=24), nullable=True))
        batch_op.add_column(
            sa.Column(
                "source",
                sa.String(length=16),
                server_default="manual",
                nullable=False,
            )
        )
        batch_op.create_check_constraint(
            "ck_online_web_results_http_status",
            "http_status IS NULL OR http_status BETWEEN 100 AND 599",
        )
        batch_op.create_check_constraint(
            "ck_online_web_results_tls",
            "tls_observation IS NULL OR tls_observation IN "
            "('verified', 'failed', 'not_checked', 'not_applicable', 'unknown')",
        )
        batch_op.create_check_constraint(
            "ck_online_web_results_source",
            "source IN ('manual')",
        )


def downgrade() -> None:
    op.execute(
        "UPDATE online_assessments SET status='running' WHERE status='in_progress'"
    )

    with op.batch_alter_table("online_web_results") as batch_op:
        batch_op.drop_constraint("ck_online_web_results_source", type_="check")
        batch_op.drop_constraint("ck_online_web_results_tls", type_="check")
        batch_op.drop_constraint(
            "ck_online_web_results_http_status", type_="check"
        )
        batch_op.drop_column("source")
        batch_op.drop_column("tls_observation")
        batch_op.drop_column("observed_headers")
        batch_op.drop_column("http_status")
        batch_op.drop_column("target_url")

    with op.batch_alter_table("online_tcp_results") as batch_op:
        batch_op.drop_constraint("ck_online_tcp_results_source", type_="check")
        batch_op.drop_column("source")

    with op.batch_alter_table("online_assessments") as batch_op:
        batch_op.drop_constraint("ck_online_assessments_status", type_="check")
        batch_op.create_check_constraint(
            "ck_online_assessments_status",
            f"status IN ({_LEGACY_ASSESSMENT_STATUSES})",
        )
        batch_op.drop_column("status_updated_at")
