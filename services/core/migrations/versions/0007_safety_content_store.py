"""Safety content store: raw content blobs and the columns the scanners now produce.

- ``content_blobs`` holds raw fetched bytes, keyed by ``blob_ref`` (``blob:sha256:<hex>``), so the
  same bytes are stored once. Purging sets ``data`` to NULL and keeps the hash, so content records
  and ledger references stay verifiable (modules/02 sections 4 and 9).
- ``content_records.visible_text``: rendered text only, so Team 3 can read it after a restart.
- ``injection_findings.location`` and ``pattern``: additive finding fields (modules/02 section 7.2).

Revision ID: 0007
Revises: 0005  (0006 is reserved for grounding checkouts, PR #14: whichever merges second points
                its down_revision at the other)
"""

from alembic import op

revision = "0007"
down_revision = "0005"
branch_labels = None
depends_on = None

UPGRADE = [
    """CREATE TABLE content_blobs (
  blob_ref      TEXT PRIMARY KEY CHECK (blob_ref ~ '^blob:sha256:[0-9a-f]{64}$'),
  content_hash  TEXT NOT NULL,
  size_bytes    INT NOT NULL CHECK (size_bytes >= 0),
  data          BYTEA,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  purged_at     TIMESTAMPTZ,
  CHECK ((data IS NULL) = (purged_at IS NOT NULL))
)""",
    "ALTER TABLE content_records ADD COLUMN visible_text TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE injection_findings ADD COLUMN location TEXT",
    "ALTER TABLE injection_findings ADD COLUMN pattern TEXT",
    "CREATE INDEX content_records_transaction_idx ON content_records (transaction_id)",
    "CREATE INDEX injection_findings_scan_idx ON injection_findings (scan_id)",
]

DOWNGRADE = [
    "DROP INDEX injection_findings_scan_idx",
    "DROP INDEX content_records_transaction_idx",
    "ALTER TABLE injection_findings DROP COLUMN pattern",
    "ALTER TABLE injection_findings DROP COLUMN location",
    "ALTER TABLE content_records DROP COLUMN visible_text",
    "DROP TABLE content_blobs",
]


def upgrade() -> None:
    conn = op.get_bind()
    for stmt in UPGRADE:
        conn.exec_driver_sql(stmt)


def downgrade() -> None:
    conn = op.get_bind()
    for stmt in DOWNGRADE:
        conn.exec_driver_sql(stmt)
