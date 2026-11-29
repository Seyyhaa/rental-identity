from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
CREATE TABLE users (
    id text PRIMARY KEY, email text UNIQUE NOT NULL, password text,
    verified boolean NOT NULL DEFAULT false, is_admin boolean NOT NULL DEFAULT false
);
CREATE TABLE sessions (
    digest text PRIMARY KEY, user_id text NOT NULL REFERENCES users(id),
    expires_at timestamptz NOT NULL
);
CREATE TABLE tokens (
    digest text PRIMARY KEY, user_id text REFERENCES users(id), kind text NOT NULL,
    target text NOT NULL, data jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
    used_at timestamptz
);
CREATE INDEX tokens_throttle ON tokens (kind, target, created_at DESC);
CREATE TABLE identities (
    provider text NOT NULL, subject text NOT NULL, user_id text NOT NULL REFERENCES users(id),
    PRIMARY KEY (provider, subject), UNIQUE (provider, user_id)
);
CREATE TABLE tenants (
    id text PRIMARY KEY, name text NOT NULL, status text NOT NULL DEFAULT 'pending',
    CHECK (status IN ('pending','approved','rejected'))
);
CREATE TABLE memberships (
    tenant_id text REFERENCES tenants(id), user_id text REFERENCES users(id),
    role text NOT NULL CHECK (role IN ('owner','staff','finance')),
    PRIMARY KEY (tenant_id, user_id)
);
CREATE TABLE audit (
    id text PRIMARY KEY, actor_id text NOT NULL, target text NOT NULL,
    action text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE oauth_states (
    digest text PRIMARY KEY, browser_digest text NOT NULL, nonce text NOT NULL,
    verifier text NOT NULL, link_user text REFERENCES users(id), expires_at timestamptz NOT NULL
);
    """)


def downgrade():
    op.execute(
        "DROP TABLE oauth_states, audit, memberships, tenants, identities, tokens, sessions, users"
    )
