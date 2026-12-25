"""OCSP responders and CAs signed by an offline root.

Revision ID: 0003
Revises: 0002
"""
from alembic import op
import sqlalchemy as sa


revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('ca_requests',
    sa.Column('name', sa.String(length=100), nullable=False),
    sa.Column('algorithm', sa.String(length=20), nullable=False),
    sa.Column('csr', sa.Text(), nullable=False),
    sa.Column('key_provider', sa.String(length=20), nullable=False),
    sa.Column('key_ref', sa.String(length=200), nullable=False),
    sa.Column('ca_id', sa.Uuid(), nullable=True),
    sa.Column('cancelled_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('tenant_id', sa.Uuid(), nullable=False),
    sa.ForeignKeyConstraint(['ca_id'], ['cas.id'], ),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_ca_requests_tenant_id'), 'ca_requests', ['tenant_id'], unique=False)
    op.add_column('cas', sa.Column('ocsp_certificate', sa.LargeBinary(), nullable=True))
    op.add_column('cas', sa.Column('ocsp_key_ref', sa.String(length=200), nullable=True))
    op.add_column('cas', sa.Column('ocsp_refresh_at', sa.DateTime(timezone=True), nullable=True))

    check = "tenant_id = NULLIF(current_setting('mjolnir.tenant_id', true), '')::uuid"
    op.execute("GRANT SELECT, INSERT, UPDATE ON ca_requests TO mjolnir_app")
    op.execute("ALTER TABLE ca_requests ENABLE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON ca_requests TO mjolnir_app USING ({check}) WITH CHECK ({check})"
    )


def downgrade() -> None:
    op.drop_column('cas', 'ocsp_refresh_at')
    op.drop_column('cas', 'ocsp_key_ref')
    op.drop_column('cas', 'ocsp_certificate')
    op.drop_index(op.f('ix_ca_requests_tenant_id'), table_name='ca_requests')
    op.drop_table('ca_requests')
