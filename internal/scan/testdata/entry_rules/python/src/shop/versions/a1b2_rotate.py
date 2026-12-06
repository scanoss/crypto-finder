import hashlib

from alembic import op


def upgrade():
    op.execute(hashlib.sha3_256(b"alembic upgrade").hexdigest())


def downgrade():
    pass
