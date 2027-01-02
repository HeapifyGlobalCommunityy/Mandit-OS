"""Independent acknowledgement for token invalidations; leave ledger delivery untouched."""

from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE event_outbox ADD COLUMN tokens_processed_at TIMESTAMPTZ")
    op.execute("""CREATE INDEX token_invalidation_pending ON event_outbox(outbox_id)
        WHERE tokens_processed_at IS NULL AND event_draft->>'event_type' IN
        ('MANDATE_REVOKED','MANDATE_SUPERSEDED','MANDATE_EXPIRED','AGENT_REVOKED')""")
    op.execute("""CREATE INDEX issued_by_mandate ON payment_tokens(mandate_id, mandate_version)
        WHERE status = 'ISSUED'""")
    op.execute("CREATE INDEX issued_by_agent ON payment_tokens(agent_id) WHERE status = 'ISSUED'")


def downgrade() -> None:
    op.execute("DROP INDEX issued_by_agent")
    op.execute("DROP INDEX issued_by_mandate")
    op.execute("ALTER TABLE event_outbox DROP COLUMN tokens_processed_at")
