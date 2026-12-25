"""Passwords for local accounts.

Revision ID: 0005
Revises: 0004
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('users', sa.Column('password_hash', sa.String(length=200), nullable=True))
    op.add_column('users', sa.Column('setup_hash', sa.String(length=64), nullable=True))
    op.add_column('users', sa.Column('setup_expires_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('users', sa.Column('failed_logins', sa.Integer(), server_default='0', nullable=False))
    op.add_column('users', sa.Column('locked_until', sa.DateTime(timezone=True), nullable=True))
    op.alter_column('users', 'last_login_at',
               existing_type=postgresql.TIMESTAMP(timezone=True),
               nullable=True)
    op.create_unique_constraint('users_setup_hash_key', 'users', ['setup_hash'])


def downgrade() -> None:
    # People who never signed in have no place in the older schema's NOT NULL column.
    op.execute("UPDATE users SET last_login_at = created_at WHERE last_login_at IS NULL")
    op.drop_constraint('users_setup_hash_key', 'users', type_='unique')
    op.alter_column('users', 'last_login_at',
               existing_type=postgresql.TIMESTAMP(timezone=True),
               nullable=False)
    op.drop_column('users', 'locked_until')
    op.drop_column('users', 'failed_logins')
    op.drop_column('users', 'setup_expires_at')
    op.drop_column('users', 'setup_hash')
    op.drop_column('users', 'password_hash')
