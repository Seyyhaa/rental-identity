import os

os.environ.setdefault("SERVICE_NAME", "identity")
os.environ.setdefault(
    "DATABASE_URL", "postgresql+psycopg://test:test@localhost/identity_db"
)
