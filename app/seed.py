import os

from sqlalchemy.orm import Session

from app.accounts.service import password_hash
from app.core import engine, execute

if os.getenv("DEMO_MODE") != "true":
    raise SystemExit("Demo mode is required")

with Session(engine) as db:
    for role in ("renter", "owner", "other", "admin"):
        execute(
            db,
            """
            INSERT INTO users(id,email,password,verified,is_admin)
            VALUES (:id,:email,:password,true,:admin) ON CONFLICT DO NOTHING
        """,
            id=role,
            email=f"{role}@example.test",
            password=password_hash("MotoKh-demo-2026"),
            admin=role == "admin",
        )
    for tenant, owner, name in (
        ("demo-shop", "owner", "Mekong Moto"),
        ("other-shop", "other", "Other Rentals"),
    ):
        execute(
            db,
            "INSERT INTO tenants VALUES (:id,:name,'approved') ON CONFLICT DO NOTHING",
            id=tenant,
            name=name,
        )
        execute(
            db,
            "INSERT INTO memberships VALUES (:id,:user,'owner') ON CONFLICT DO NOTHING",
            id=tenant,
            user=owner,
        )
    db.commit()
