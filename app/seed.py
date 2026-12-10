# Demo data for local runs, classroom demos and the acceptance tests:
#   python -m app.seed
#
# Creates four verified accounts, all with the password MotoKh-demo-2026:
#   renter@example.test  a renter
#   owner@example.test   owner of "Mekong Moto" (demo-shop)
#   other@example.test   owner of "Other Rentals" (other-shop)
#   admin@example.test   platform administrator
# The ids are readable ("renter", "demo-shop", ...) because the acceptance and
# browser tests refer to them. ON CONFLICT DO NOTHING makes it safe to run twice.

import os

from sqlalchemy.orm import Session

from app.accounts.service import password_hash
from app.core import engine, execute

# Refuse to run unless demo mode is switched on explicitly, so the known demo
# password can never be planted in a real deployment by mistake.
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
    # Two approved shops, so the tests can check that one shop's staff cannot
    # see the other shop's data.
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
