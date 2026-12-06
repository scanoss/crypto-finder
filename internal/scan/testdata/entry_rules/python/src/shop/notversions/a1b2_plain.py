import hashlib


def upgrade():
    return hashlib.sha3_512(b"no alembic").hexdigest()
