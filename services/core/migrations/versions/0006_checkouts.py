"""Team 3: checkout snapshots table (modules/03 section 3, REFERENCE section 13).

Revision ID: 0006
Revises: 0005
"""

from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

STATEMENTS = [
    """CREATE TABLE checkouts (
  snapshot_id              TEXT PRIMARY KEY,
  checkout_id              TEXT NOT NULL,
  transaction_id           TEXT NOT NULL,
  merchant_id              TEXT NOT NULL,
  merchant_domain          TEXT NOT NULL,
  payee_id                 TEXT NOT NULL,
  amount_minor             BIGINT NOT NULL CHECK (amount_minor > 0),
  currency                 CHAR(3) NOT NULL,
  checkout_hash            TEXT NOT NULL,
  kid                      TEXT NOT NULL,
  merchant_signature_valid BOOLEAN NOT NULL,
  signed_jws               TEXT NOT NULL,
  payload                  JSONB NOT NULL,
  expires_at               TIMESTAMPTZ NOT NULL,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT now()
)""",
    "CREATE INDEX ix_checkouts_checkout_id_created_at ON checkouts (checkout_id, created_at DESC)",
    "CREATE INDEX ix_checkouts_merchant_id ON checkouts (merchant_id)",
]


def upgrade() -> None:
    conn = op.get_bind()
    for stmt in STATEMENTS:
        conn.exec_driver_sql(stmt)


def downgrade() -> None:
    conn = op.get_bind()
    conn.exec_driver_sql("DROP INDEX IF EXISTS ix_checkouts_merchant_id")
    conn.exec_driver_sql("DROP INDEX IF EXISTS ix_checkouts_checkout_id_created_at")
    conn.exec_driver_sql("DROP TABLE IF EXISTS checkouts")
