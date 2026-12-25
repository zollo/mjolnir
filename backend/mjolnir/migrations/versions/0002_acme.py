"""ACME endpoints, accounts, orders and challenges.

Revision ID: 0002
Revises: 0001
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


ROLE = "mjolnir_app"
GRANTS = {
    # Nonces are the one thing that is deleted: using one removes it.
    "acme_nonces": "SELECT, INSERT, DELETE",
    "acme_endpoints": "SELECT, INSERT, UPDATE",
    "acme_accounts": "SELECT, INSERT, UPDATE",
    "acme_access_keys": "SELECT, INSERT, UPDATE",
    "acme_orders": "SELECT, INSERT, UPDATE",
    "acme_authorizations": "SELECT, INSERT, UPDATE",
    "acme_challenges": "SELECT, INSERT, UPDATE",
}


def upgrade() -> None:
    op.create_table('acme_nonces',
    sa.Column('nonce', sa.String(length=43), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('tenant_id', sa.Uuid(), nullable=False),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('nonce')
    )
    op.create_index(op.f('ix_acme_nonces_expires_at'), 'acme_nonces', ['expires_at'], unique=False)
    op.create_index(op.f('ix_acme_nonces_tenant_id'), 'acme_nonces', ['tenant_id'], unique=False)
    op.create_table('acme_endpoints',
    sa.Column('name', sa.String(length=40), nullable=False),
    sa.Column('ca_id', sa.Uuid(), nullable=False),
    sa.Column('template_id', sa.Uuid(), nullable=False),
    sa.Column('access_key_required', sa.Boolean(), nullable=False),
    sa.Column('enabled', sa.Boolean(), nullable=False),
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('tenant_id', sa.Uuid(), nullable=False),
    sa.ForeignKeyConstraint(['ca_id'], ['cas.id'], ),
    sa.ForeignKeyConstraint(['template_id'], ['templates.id'], ),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('tenant_id', 'name')
    )
    op.create_index(op.f('ix_acme_endpoints_tenant_id'), 'acme_endpoints', ['tenant_id'], unique=False)
    op.create_table('acme_accounts',
    sa.Column('endpoint_id', sa.Uuid(), nullable=False),
    sa.Column('jwk', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('thumbprint', sa.String(length=43), nullable=False),
    sa.Column('contact', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('status', sa.String(length=20), nullable=False),
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('tenant_id', sa.Uuid(), nullable=False),
    sa.ForeignKeyConstraint(['endpoint_id'], ['acme_endpoints.id'], ),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('endpoint_id', 'thumbprint')
    )
    op.create_index(op.f('ix_acme_accounts_tenant_id'), 'acme_accounts', ['tenant_id'], unique=False)
    op.create_table('acme_access_keys',
    sa.Column('endpoint_id', sa.Uuid(), nullable=False),
    sa.Column('name', sa.String(length=100), nullable=False),
    sa.Column('secret', sa.Text(), nullable=True),
    sa.Column('account_id', sa.Uuid(), nullable=True),
    sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('tenant_id', sa.Uuid(), nullable=False),
    sa.ForeignKeyConstraint(['account_id'], ['acme_accounts.id'], ),
    sa.ForeignKeyConstraint(['endpoint_id'], ['acme_endpoints.id'], ),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_acme_access_keys_endpoint_id'), 'acme_access_keys', ['endpoint_id'], unique=False)
    op.create_index(op.f('ix_acme_access_keys_tenant_id'), 'acme_access_keys', ['tenant_id'], unique=False)
    op.create_table('acme_orders',
    sa.Column('account_id', sa.Uuid(), nullable=False),
    sa.Column('status', sa.String(length=20), nullable=False),
    sa.Column('identifiers', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('error', postgresql.JSONB(none_as_null=True, astext_type=sa.Text()), nullable=True),
    sa.Column('certificate_id', sa.Uuid(), nullable=True),
    sa.Column('replaces_id', sa.Uuid(), nullable=True),
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('tenant_id', sa.Uuid(), nullable=False),
    sa.ForeignKeyConstraint(['account_id'], ['acme_accounts.id'], ),
    sa.ForeignKeyConstraint(['certificate_id'], ['certificates.id'], ),
    sa.ForeignKeyConstraint(['replaces_id'], ['certificates.id'], ),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_acme_orders_account_id'), 'acme_orders', ['account_id'], unique=False)
    op.create_index(op.f('ix_acme_orders_certificate_id'), 'acme_orders', ['certificate_id'], unique=False)
    op.create_index(op.f('ix_acme_orders_replaces_id'), 'acme_orders', ['replaces_id'], unique=False)
    op.create_index(op.f('ix_acme_orders_tenant_id'), 'acme_orders', ['tenant_id'], unique=False)
    op.create_table('acme_authorizations',
    sa.Column('order_id', sa.Uuid(), nullable=False),
    sa.Column('kind', sa.String(length=10), nullable=False),
    sa.Column('name', sa.String(length=255), nullable=False),
    sa.Column('wildcard', sa.Boolean(), nullable=False),
    sa.Column('status', sa.String(length=20), nullable=False),
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('tenant_id', sa.Uuid(), nullable=False),
    sa.ForeignKeyConstraint(['order_id'], ['acme_orders.id'], ),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_acme_authorizations_order_id'), 'acme_authorizations', ['order_id'], unique=False)
    op.create_index(op.f('ix_acme_authorizations_tenant_id'), 'acme_authorizations', ['tenant_id'], unique=False)
    op.create_table('acme_challenges',
    sa.Column('authorization_id', sa.Uuid(), nullable=False),
    sa.Column('kind', sa.String(length=20), nullable=False),
    sa.Column('token', sa.String(length=43), nullable=False),
    sa.Column('status', sa.String(length=20), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('validated_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('error', postgresql.JSONB(none_as_null=True, astext_type=sa.Text()), nullable=True),
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('tenant_id', sa.Uuid(), nullable=False),
    sa.ForeignKeyConstraint(['authorization_id'], ['acme_authorizations.id'], ),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_acme_challenges_authorization_id'), 'acme_challenges', ['authorization_id'], unique=False)
    op.create_index(op.f('ix_acme_challenges_tenant_id'), 'acme_challenges', ['tenant_id'], unique=False)

    for table, privileges in GRANTS.items():
        check = "tenant_id = NULLIF(current_setting('mjolnir.tenant_id', true), '')::uuid"
        op.execute(f"GRANT {privileges} ON {table} TO {ROLE}")
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} TO {ROLE} USING ({check}) WITH CHECK ({check})"
        )


def downgrade() -> None:
    op.drop_index(op.f('ix_acme_challenges_tenant_id'), table_name='acme_challenges')
    op.drop_index(op.f('ix_acme_challenges_authorization_id'), table_name='acme_challenges')
    op.drop_table('acme_challenges')
    op.drop_index(op.f('ix_acme_authorizations_tenant_id'), table_name='acme_authorizations')
    op.drop_index(op.f('ix_acme_authorizations_order_id'), table_name='acme_authorizations')
    op.drop_table('acme_authorizations')
    op.drop_index(op.f('ix_acme_orders_tenant_id'), table_name='acme_orders')
    op.drop_index(op.f('ix_acme_orders_replaces_id'), table_name='acme_orders')
    op.drop_index(op.f('ix_acme_orders_certificate_id'), table_name='acme_orders')
    op.drop_index(op.f('ix_acme_orders_account_id'), table_name='acme_orders')
    op.drop_table('acme_orders')
    op.drop_index(op.f('ix_acme_access_keys_tenant_id'), table_name='acme_access_keys')
    op.drop_index(op.f('ix_acme_access_keys_endpoint_id'), table_name='acme_access_keys')
    op.drop_table('acme_access_keys')
    op.drop_index(op.f('ix_acme_accounts_tenant_id'), table_name='acme_accounts')
    op.drop_table('acme_accounts')
    op.drop_index(op.f('ix_acme_endpoints_tenant_id'), table_name='acme_endpoints')
    op.drop_table('acme_endpoints')
    op.drop_index(op.f('ix_acme_nonces_tenant_id'), table_name='acme_nonces')
    op.drop_index(op.f('ix_acme_nonces_expires_at'), table_name='acme_nonces')
    op.drop_table('acme_nonces')
