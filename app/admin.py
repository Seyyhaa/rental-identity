"""Bootstrap an administrator from a locally verified account."""

import argparse

from sqlalchemy.orm import Session

from app.accounts.service import audit
from app.core import engine, one

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("email")
args = parser.parse_args()
with Session(engine) as db:
    user = one(
        db,
        "UPDATE users SET is_admin=true WHERE email=:email AND verified RETURNING id",
        email=args.email.strip().lower(),
    )
    if not user:
        raise SystemExit("No verified account matches the supplied email")
    audit(db, "host-operator", user["id"], "platform_admin.granted")
    db.commit()
print("Platform administrator granted")
