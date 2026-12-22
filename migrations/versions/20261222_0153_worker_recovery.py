"""Expand delivery history and mailbox scheduling without rewriting old receipts."""
from alembic import op
import sqlalchemy as sa

revision = "20261222_0153"
down_revision = "20261124_0152"
branch_labels = None
depends_on = None
serviceops_migration_phase = "expand"


def upgrade():
    inspector = sa.inspect(op.get_bind())
    for table, columns in (
        ("integration_delivery", (
            sa.Column("recipient_key", sa.String(64)),
            sa.Column("retry_at", sa.DateTime(timezone=True)),
        )),
        ("client_mailbox", (sa.Column("poll_progress_json", sa.Text()),)),
    ):
        existing = {column["name"] for column in inspector.get_columns(table)}
        for column in columns:
            if column.name not in existing:
                op.add_column(table, column)
    name = "ix_delivery_event_destination"
    if name not in {item["name"] for item in inspector.get_indexes("integration_delivery")}:
        op.create_index(name, "integration_delivery", ["outbox_event_id", "connection_id", "channel", "recipient_key"])


def downgrade():
    op.drop_index("ix_delivery_event_destination", table_name="integration_delivery")
    op.drop_column("client_mailbox", "poll_progress_json")
    op.drop_column("integration_delivery", "retry_at")
    op.drop_column("integration_delivery", "recipient_key")
