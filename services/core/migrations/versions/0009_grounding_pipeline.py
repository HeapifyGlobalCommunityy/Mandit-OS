"""Team 3: proposals, claims, verifications, and abstentions tables (modules/03).

Revision ID: 0009
Revises: 0008
"""

from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None

STATEMENTS = [
    """CREATE TABLE proposals (
  proposal_id           TEXT PRIMARY KEY,
  transaction_id        TEXT NOT NULL,
  mandate_id            TEXT NOT NULL,
  agent_id              TEXT NOT NULL,
  agent_key_thumbprint  TEXT NOT NULL,
  checkout_id           TEXT NOT NULL,
  checkout_hash         TEXT NOT NULL,
  payment_method        TEXT NOT NULL,
  stated                JSONB NOT NULL,
  source_ids            JSONB NOT NULL,
  alternatives_seen     JSONB NOT NULL,
  rationale_untrusted   TEXT,
  proposal_hash         TEXT NOT NULL,
  status                TEXT NOT NULL CHECK (status IN (
                          'SUBMITTED','VERIFIED','DECIDED','AWAITING_USER',
                          'REVERIFYING','APPROVED','REJECTED','BLOCKED',
                          'EXECUTING','PAID','FAILED'
                        )),
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
)""",
    "CREATE INDEX ix_proposals_transaction_id ON proposals (transaction_id)",
    "CREATE INDEX ix_proposals_checkout_id ON proposals (checkout_id)",
    """CREATE TABLE claims (
  claim_id             TEXT PRIMARY KEY,
  proposal_id          TEXT NOT NULL,
  verification_id      TEXT NOT NULL,
  claim_type           TEXT NOT NULL,
  criticality          TEXT NOT NULL CHECK (criticality IN ('CRITICAL','STANDARD','INFORMATIONAL')),
  asserted_value       JSONB NOT NULL,
  authoritative_value  JSONB,
  source_type          TEXT,
  source_ref           TEXT,
  source_hash          TEXT,
  source_signed        BOOLEAN NOT NULL DEFAULT FALSE,
  observed_at          TIMESTAMPTZ,
  method               TEXT NOT NULL,
  status               TEXT NOT NULL CHECK (status IN ('VERIFIED','MISMATCH','UNVERIFIABLE','STALE','RECORDED')),
  confidence           NUMERIC(4,3) NOT NULL,
  fact_id              TEXT,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
)""",
    "CREATE INDEX ix_claims_proposal_verification ON claims (proposal_id, verification_id)",
    """CREATE TABLE verifications (
  verification_id       TEXT PRIMARY KEY,
  proposal_id           TEXT NOT NULL,
  proposal_hash         TEXT NOT NULL,
  attempt               INT NOT NULL CHECK (attempt IN (1, 2)),
  checkout_snapshot_id  TEXT NOT NULL,
  checkout_id           TEXT NOT NULL,
  checkout_hash         TEXT NOT NULL,
  calculation           JSONB NOT NULL,
  mandate_match         JSONB NOT NULL,
  selection             JSONB NOT NULL,
  trust                 JSONB NOT NULL,
  abstentions           JSONB NOT NULL,
  critical_unverified   JSONB NOT NULL,
  verifier_version      TEXT NOT NULL,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
)""",
    "CREATE INDEX ix_verifications_proposal_attempt ON verifications (proposal_id, attempt DESC, created_at DESC)",
    """CREATE TABLE abstentions (
  abstention_id    TEXT PRIMARY KEY,
  verification_id  TEXT NOT NULL,
  proposal_id      TEXT NOT NULL,
  claim_id         TEXT,
  code             TEXT NOT NULL,
  template_id      TEXT NOT NULL,
  params           JSONB NOT NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
)""",
    "CREATE INDEX ix_abstentions_proposal_verification ON abstentions (proposal_id, verification_id)",
]


def upgrade() -> None:
    conn = op.get_bind()
    for stmt in STATEMENTS:
        conn.exec_driver_sql(stmt)


def downgrade() -> None:
    conn = op.get_bind()
    for idx in [
        "ix_abstentions_proposal_verification",
        "ix_verifications_proposal_attempt",
        "ix_claims_proposal_verification",
        "ix_proposals_checkout_id",
        "ix_proposals_transaction_id",
    ]:
        conn.exec_driver_sql(f"DROP INDEX IF EXISTS {idx}")
    for table in ["abstentions", "verifications", "claims", "proposals"]:
        conn.exec_driver_sql(f"DROP TABLE IF EXISTS {table}")
