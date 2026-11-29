import hashlib
import hmac
import json
import os
import secrets
import smtplib
from datetime import timedelta
from email.message import EmailMessage
from urllib.parse import urlencode

from fastapi import HTTPException, Request

from app.core import execute, many, now, one, uid


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    hashed = hashlib.scrypt(
        password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1
    )
    return f"{salt}:{hashed.hex()}"


def check_password(password, stored):
    salt = stored.split(":")[0] if stored else "0" * 32
    candidate = password_hash(password, salt)
    return hmac.compare_digest(candidate, stored or "disabled")


def new_session(db, user_id):
    token = secrets.token_urlsafe(32)
    execute(
        db,
        "INSERT INTO sessions VALUES (:digest,:user,:expires)",
        digest=digest(token),
        user=user_id,
        expires=now() + timedelta(hours=12),
    )
    return {"token": token}


def current(db, request: Request):
    header = request.headers.get("authorization", "")
    user = (
        one(
            db,
            """
        SELECT u.id,u.email,u.verified,u.is_admin FROM users u JOIN sessions s ON u.id=s.user_id
        WHERE s.digest=:digest AND s.expires_at>now()
    """,
            digest=digest(header.removeprefix("Bearer ")),
        )
        if header.startswith("Bearer ")
        else None
    )
    if not user:
        raise HTTPException(401, "Sign in to continue")
    user["memberships"] = many(
        db,
        """
        SELECT m.tenant_id,t.name,m.role,t.status FROM memberships m JOIN tenants t ON t.id=m.tenant_id
        WHERE m.user_id=:user ORDER BY t.name
    """,
        user=user["id"],
    )
    return user


def issue(db, kind, target, user=None, data=None):
    execute(
        db,
        "SELECT pg_advisory_xact_lock(hashtextextended(:key,0))",
        key=f"{kind}:{target}",
    )
    previous = one(
        db,
        """
        SELECT 1 FROM tokens WHERE kind=:kind AND target=:target
        AND created_at>now()-interval '60 seconds'
    """,
        kind=kind,
        target=target,
    )
    if previous:
        return None
    execute(
        db,
        "UPDATE tokens SET used_at=now() WHERE kind=:kind AND target=:target AND used_at IS NULL",
        kind=kind,
        target=target,
    )
    token = secrets.token_urlsafe(32)
    execute(
        db,
        """
        INSERT INTO tokens (digest,user_id,kind,target,data,expires_at)
        VALUES (:digest,:user,:kind,:target,CAST(:data AS jsonb),:expires)
    """,
        digest=digest(token),
        user=user,
        kind=kind,
        target=target,
        data=json.dumps(data or {}),
        expires=now() + timedelta(minutes=30 if kind != "invite" else 1440),
    )
    return token


def consume(db, kind, token):
    value = one(
        db,
        """
        UPDATE tokens SET used_at=now() WHERE kind=:kind AND digest=:digest
        AND used_at IS NULL AND expires_at>now() RETURNING *
    """,
        kind=kind,
        digest=digest(token),
    )
    if not value:
        raise HTTPException(400, "Link is invalid or expired")
    return value


def send_link(kind, address, token):
    if token is None:
        return
    message = EmailMessage()
    message["From"] = os.getenv("SMTP_FROM", "motokh@example.test")
    message["To"] = address
    message["Subject"] = {
        "verify": "Verify your MotoKh address",
        "reset": "Reset your MotoKh password",
        "invite": "Join a MotoKh shop",
    }[kind]
    query = urlencode({"action": kind, "token": token})
    message.set_content(
        f"{message['Subject']}\n\n{os.environ['APP_ORIGIN']}/account?{query}\n"
    )
    try:
        with smtplib.SMTP(
            os.environ["SMTP_HOST"], int(os.getenv("SMTP_PORT", "1025")), timeout=5
        ) as smtp:
            if os.getenv("SMTP_STARTTLS") == "true":
                smtp.starttls()
            if os.getenv("SMTP_USER"):
                smtp.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException):
        raise HTTPException(503, "Email service temporarily unavailable") from None


def audit(db, user, target, action):
    execute(
        db,
        "INSERT INTO audit(id,actor_id,target,action) VALUES (:id,:user,:target,:action)",
        id=uid(),
        user=user,
        target=target,
        action=action,
    )
