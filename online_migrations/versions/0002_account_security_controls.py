"""Add account verification, revocable sessions, and persistent throttling."""

from alembic import op
import sqlalchemy as sa

revision = "0002_account_security_controls"
down_revision = "0001_online_users"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "online_users",
        sa.Column(
            "email_verified",
            sa.Boolean(),
            server_default=sa.false(),
            nullable=False,
        ),
    )
    op.create_table(
        "online_sessions",
        sa.Column("session_hash", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"], ["online_users.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("session_hash"),
    )
    op.create_index(
        "ix_online_sessions_user_id", "online_sessions", ["user_id"]
    )
    op.create_index(
        "ix_online_sessions_expires_at", "online_sessions", ["expires_at"]
    )
    op.create_table(
        "email_verification_tokens",
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"], ["online_users.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("user_id"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index(
        "ix_email_verification_tokens_expires_at",
        "email_verification_tokens",
        ["expires_at"],
    )
    op.create_table(
        "online_rate_limit_buckets",
        sa.Column("scope", sa.String(length=32), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("window_start", sa.BigInteger(), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("scope", "key_hash", "window_start"),
    )
    op.create_index(
        "ix_online_rate_limit_buckets_window_start",
        "online_rate_limit_buckets",
        ["window_start"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_online_rate_limit_buckets_window_start",
        table_name="online_rate_limit_buckets",
    )
    op.drop_table("online_rate_limit_buckets")
    op.drop_index(
        "ix_email_verification_tokens_expires_at",
        table_name="email_verification_tokens",
    )
    op.drop_table("email_verification_tokens")
    op.drop_index("ix_online_sessions_expires_at", table_name="online_sessions")
    op.drop_index("ix_online_sessions_user_id", table_name="online_sessions")
    op.drop_table("online_sessions")
    op.drop_column("online_users", "email_verified")
