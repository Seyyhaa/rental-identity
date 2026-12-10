# Building blocks used by the endpoints in router.py and google.py: password
# hashing, sessions, one-time email links, sending email and the audit log.
#
# Rule used throughout: secrets (session tokens, email links) are random values
# that are given to the user once. The database keeps only their SHA-256 digest,
# so a leaked copy of identity_db does not contain any working token.

import hashlib
import hmac
import json
import os
import secrets
import smtplib
from datetime import timedelta
from urllib.parse import urlencode

from fastapi import HTTPException, Request

from app.accounts.mail import compose
from app.core import execute, many, now, one, uid


# SHA-256 fingerprint of a token. Tokens are long random values, so a fast hash
# is enough here (passwords need the slow scrypt below).
def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


# Hashes a password with scrypt, which is slow and memory-hard on purpose to make
# guessing expensive. Each password gets its own random 16-byte salt, stored in
# front of the hash as "salt:hash".
def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    hashed = hashlib.scrypt(
        password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1
    )
    return f"{salt}:{hashed.hex()}"


# Re-hashes the given password with the stored salt and compares in constant
# time. With no stored hash (unknown email, or a Google-only account) it still
# hashes with a dummy salt and compares against a value that can never match,
# so every failed login takes the same time.
def check_password(password, stored):
    salt = stored.split(":")[0] if stored else "0" * 32
    candidate = password_hash(password, salt)
    return hmac.compare_digest(candidate, stored or "disabled")


# Signs a user in: creates a random token valid for 12 hours, stores only its
# digest, and returns the token itself once. The web app keeps it in the
# motokh_session cookie, whose lifetime is also 12 hours.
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


# Finds the signed-in user from the "Authorization: Bearer <token>" header, or
# answers 401. This is what /v1/me returns to every other service:
#   id, email, verified, is_admin, and memberships, a list of
#   {tenant_id, name, role, status} where status is the SHOP's approval status.
# The other services pass this to staff() and admin() in app/core.py.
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


# Creates a one-time email link of a given kind ("verify", "reset" or "invite")
# for a target (an email address, or "shop:email" for invitations).
# Returns the token to put in the email, or None when no email should be sent.
def issue(db, kind, target, user=None, data=None):
    # Serialise requests for the same kind and target, so two clicks at the same
    # moment cannot both pass the throttle check below.
    execute(
        db,
        "SELECT pg_advisory_xact_lock(hashtextextended(:key,0))",
        key=f"{kind}:{target}",
    )
    # Throttle: at most one email per kind and target every 60 seconds.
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
    # Cancel older unused links of the same kind, so only the newest one works.
    execute(
        db,
        "UPDATE tokens SET used_at=now() WHERE kind=:kind AND target=:target AND used_at IS NULL",
        kind=kind,
        target=target,
    )
    token = secrets.token_urlsafe(32)
    # Verify and reset links last 30 minutes; invitations last 24 hours.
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


# Uses a link from an email. A single UPDATE marks it used only if it is the
# right kind, not used yet and not expired, so the same link can never work
# twice, even with two requests at the same moment. Any other case is a 400.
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


# Emails the link to the user as APP_ORIGIN/account?action=<kind>&token=<token>.
# The account page of the web app reads those two values and calls the matching
# endpoint. The message itself is built in mail.py. A None token means
# issue() decided not to send anything. If the mail server cannot be reached,
# the user gets a clear 503 instead of a silent failure.
def send_link(kind, address, token, context=None):
    if token is None:
        return
    query = urlencode({"action": kind, "token": token})
    message = compose(
        kind, address, f"{os.environ['APP_ORIGIN']}/account?{query}", context
    )
    try:
        with smtplib.SMTP(
            os.environ["SMTP_HOST"], int(os.getenv("SMTP_PORT", "1025")), timeout=5
        ) as smtp:
            # STARTTLS and login are used with a real mail provider; the local
            # Mailpit catcher needs neither.
            if os.getenv("SMTP_STARTTLS") == "true":
                smtp.starttls()
            if os.getenv("SMTP_USER"):
                smtp.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException):
        raise HTTPException(503, "Email service temporarily unavailable") from None


# Records who did what (shop submitted, approved or rejected, staff invited or
# accepted, admin granted). Written in the same transaction as the change itself.
def audit(db, user, target, action):
    execute(
        db,
        "INSERT INTO audit(id,actor_id,target,action) VALUES (:id,:user,:target,:action)",
        id=uid(),
        user=user,
        target=target,
        action=action,
    )
