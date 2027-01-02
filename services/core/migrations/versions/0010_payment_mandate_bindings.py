"""Store frozen consent without inferring authorization for legacy decisions or tokens."""

from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""ALTER TABLE decisions ADD COLUMN mandate_id TEXT,
        ADD COLUMN mandate_version INTEGER CHECK (mandate_version > 0),
        ADD CONSTRAINT decision_binding_pair CHECK ((mandate_id IS NULL) = (mandate_version IS NULL))""")
    op.execute(
        "ALTER TABLE mandate_spend ADD COLUMN mandate_version INTEGER CHECK (mandate_version > 0)"
    )
    op.execute("""ALTER TABLE payment_tokens ADD COLUMN agent_id TEXT,
        ADD COLUMN mandate_version INTEGER CHECK (mandate_version > 0),
        ADD CONSTRAINT token_binding_pair CHECK ((agent_id IS NULL) = (mandate_version IS NULL))""")


def downgrade() -> None:
    op.execute("ALTER TABLE payment_tokens DROP COLUMN mandate_version, DROP COLUMN agent_id")
    op.execute("ALTER TABLE mandate_spend DROP COLUMN mandate_version")
    op.execute("ALTER TABLE decisions DROP COLUMN mandate_version, DROP COLUMN mandate_id")
