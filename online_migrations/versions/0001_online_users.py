"""Create isolated ThreatLens Online accounts.

Revision ID: 0001_online_users
Revises:
"""

from alembic import op
import sqlalchemy as sa

revision = "0001_online_users"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "online_users",
        sa.Column("id", sa.Integer(), sa.Identity(), nullable=False),
        sa.Column("full_name", sa.String(length=120), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("password_hash", sa.String(length=512), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.CheckConstraint(
            "role IN ('user', 'administrator')",
            name="ck_threatlens_online_users_role",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_online_users"),
        sa.UniqueConstraint(
            "email",
            name="uq_threatlens_online_users_email",
        ),
    )


def downgrade() -> None:
    raise RuntimeError(
        "The initial online-account schema is not automatically reversible."
    )
