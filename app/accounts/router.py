# HTTP endpoints of the Identity service. main.py mounts this router under /v1.
#
# The browser never calls these routes directly: it calls /api/identity/... on
# the web app, whose proxy forwards the request and swaps the session cookie for
# an "Authorization: Bearer <token>" header. Routes under /internal/ are called
# only by the other services: they need the X-Internal-Key header and the proxy
# does not forward them.

from fastapi import APIRouter, Depends, HTTPException, Request

from app.accounts.google import finish, start
from app.accounts.schemas import (
    Credentials,
    Decision,
    Email,
    GoogleFinish,
    GoogleStart,
    Invite,
    Reset,
    Shop,
    Token,
)
from app.accounts.service import (
    audit,
    check_password,
    consume,
    current,
    digest,
    issue,
    new_session,
    password_hash,
    send_link,
)
from app.core import admin, database, execute, internal, many, one, uid

router = APIRouter()


# --- Accounts: register, sign in, sign out ------------------------------------


# Creates an account and emails a verification link. The reply is always 202
# {"accepted": true}, even when the email is already registered, so the form
# cannot be used to find out which addresses have accounts.
@router.post("/register", status_code=202)
def register(body: Credentials, db=Depends(database)):
    user_id = uid()
    address = body.email
    # Preserve an existing account's credentials and keep the response uniform.
    user = one(
        db,
        """
        INSERT INTO users(id,email,password) VALUES (:id,:email,:password)
        ON CONFLICT (email) DO NOTHING RETURNING id
    """,
        id=user_id,
        email=address,
        password=password_hash(body.password),
    )
    # Only a new account gets a link. Commit before sending, so the link
    # exists in the database by the time the user clicks it.
    token = issue(db, "verify", address, user_id) if user else None
    db.commit()
    send_link("verify", address, token)
    return {"accepted": True}


# Checks the password and returns a new session token. The web proxy moves the
# token into the HttpOnly motokh_session cookie, so page scripts never see it.
@router.post("/login")
def login(body: Credentials, db=Depends(database)):
    user = one(db, "SELECT id,password FROM users WHERE email=:email", email=body.email)
    # An unknown email still goes through the password hash, so the response
    # time does not reveal whether the account exists.
    if not check_password(body.password, user["password"] if user else None):
        raise HTTPException(401, "Invalid credentials")
    result = new_session(db, user["id"])
    db.commit()
    return result


# The most used endpoint of the platform. Fleet, Booking, Payments and Media call
# it on every signed-in request (through actor() in app/core.py) to learn who
# the user is, and which shops they belong to with which role and shop status.
@router.get("/me")
def me(request: Request, db=Depends(database)):
    return current(db, request)


# Deletes this session from the database, so the token stops working at once.
# The web proxy then clears the cookie.
@router.post("/logout")
def logout(request: Request, db=Depends(database)):
    current(db, request)
    execute(
        db,
        "DELETE FROM sessions WHERE digest=:digest",
        digest=digest(request.headers["authorization"].removeprefix("Bearer ")),
    )
    db.commit()
    return {"signed_out": True}


# --- Email links: verify an address, reset a password -------------------------


# One handler serves both routes; the URL decides which kind of link is sent.
# A verify link goes only to an unverified account, a reset link to any account.
# The reply is the same whether or not the email exists.
@router.post("/verify/request", status_code=202)
@router.post("/reset/request", status_code=202)
def email_request(body: Email, request: Request, db=Depends(database)):
    kind = "reset" if "/reset/" in request.url.path else "verify"
    user = one(db, "SELECT id,verified FROM users WHERE email=:email", email=body.email)
    token = (
        issue(db, kind, body.email, user["id"])
        if user and (kind == "reset" or not user["verified"])
        else None
    )
    db.commit()
    send_link(kind, body.email, token)
    return {"accepted": True}


# The user clicked the link in the verification email. consume() accepts a link
# only once and only before it expires.
@router.post("/verify")
def verify(body: Token, db=Depends(database)):
    link = consume(db, "verify", body.token)
    execute(db, "UPDATE users SET verified=true WHERE id=:id", id=link["user_id"])
    db.commit()
    return {"verified": True}


# Sets the new password. Receiving the email also proves the address, so the
# account becomes verified. Every existing session is deleted: whoever knew the
# old password is signed out everywhere.
@router.post("/reset")
def reset(body: Reset, db=Depends(database)):
    link = consume(db, "reset", body.token)
    execute(
        db,
        "UPDATE users SET password=:password,verified=true WHERE id=:id",
        id=link["user_id"],
        password=password_hash(body.password),
    )
    execute(db, "DELETE FROM sessions WHERE user_id=:id", id=link["user_id"])
    db.commit()
    return {"reset": True}


# --- Shops (tenants) and platform approval ------------------------------------


# A verified user registers a shop. It starts as "pending" with the user as its
# owner. Until the platform admin approves it, Fleet hides its listings and
# staff() in every service refuses its members.
@router.post("/shops", status_code=201)
def shop(body: Shop, request: Request, db=Depends(database)):
    user = current(db, request)
    if not user["verified"]:
        raise HTTPException(403, "Verify your email before registering a shop")
    tenant = uid()
    execute(
        db,
        "INSERT INTO tenants(id,name) VALUES (:id,:name)",
        id=tenant,
        name=body.name.strip(),
    )
    execute(
        db,
        "INSERT INTO memberships VALUES (:tenant,:user,'owner')",
        tenant=tenant,
        user=user["id"],
    )
    audit(db, user["id"], tenant, "shop.submitted")
    db.commit()
    return {"id": tenant, "status": "pending"}


# Platform admin only: every shop, for the review list on the platform dashboard.
@router.get("/admin/shops")
def shops(request: Request, db=Depends(database)):
    admin(current(db, request))
    return many(db, "SELECT * FROM tenants ORDER BY name,id")


# Platform admin only: approve or reject a shop. The decision goes to the audit
# table. It takes effect at once, because the other services read the shop
# status from /me or /shops/{tenant}/status on every request.
@router.put("/admin/shops/{tenant}")
def decide(tenant: str, body: Decision, request: Request, db=Depends(database)):
    user = current(db, request)
    admin(user)
    result = one(
        db,
        "UPDATE tenants SET status=:status WHERE id=:id RETURNING *",
        status=body.status,
        id=tenant,
    )
    if not result:
        raise HTTPException(404, "Shop not found")
    audit(db, user["id"], tenant, f"shop.{body.status}")
    db.commit()
    return result


# Public, no sign-in needed. Fleet uses it to show listings only from approved
# shops, and Media uses it to decide whether a shop logo is public. A shop that
# does not exist answers "missing" rather than 404.
@router.get("/shops/{tenant}/status")
def shop_status(tenant: str, db=Depends(database)):
    return one(db, "SELECT status FROM tenants WHERE id=:id", id=tenant) or {
        "status": "missing"
    }


# --- Staff invitations ---------------------------------------------------------


# The owner of an approved shop invites someone as "staff" (operations) or
# "finance". The invitation is a one-time link, valid for 24 hours, that remembers
# the shop, the email and the role.
@router.post("/shops/{tenant}/invite", status_code=202)
def invite(tenant: str, body: Invite, request: Request, db=Depends(database)):
    from app.core import staff

    user = current(db, request)
    # Only an owner may invite, and staff() also requires the shop to be approved.
    staff(user, tenant, ("owner",))
    token = issue(
        db,
        "invite",
        f"{tenant}:{body.email}",
        data={
            "tenant": tenant,
            "email": body.email,
            "role": body.role,
        },
    )
    audit(db, user["id"], tenant, "staff.invited")
    # The shop name is only used to personalise the invitation email.
    shop = one(db, "SELECT name FROM tenants WHERE id=:tenant", tenant=tenant)
    db.commit()
    send_link(
        "invite",
        body.email,
        token,
        {"shop": shop["name"] if shop else None, "role": body.role},
    )
    return {"accepted": True}


# The invited person accepts while signed in. Their account must be verified
# and use the exact email that was invited, so a forwarded link is useless to
# anyone else. If the check fails, nothing is committed and the link stays
# unused.
@router.post("/invite")
def accept(body: Token, request: Request, db=Depends(database)):
    user = current(db, request)
    invitation = consume(db, "invite", body.token)["data"]
    if not user["verified"] or user["email"] != invitation["email"]:
        raise HTTPException(403, "Sign in with the verified invited email")
    execute(
        db,
        """
        INSERT INTO memberships VALUES (:tenant,:user,:role)
        ON CONFLICT (tenant_id,user_id) DO NOTHING
    """,
        tenant=invitation["tenant"],
        user=user["id"],
        role=invitation["role"],
    )
    audit(db, user["id"], invitation["tenant"], "staff.accepted")
    db.commit()
    return {"accepted": True}


# --- Google sign-in (details in google.py) ------------------------------------


# Step 1: returns the Google sign-in URL. With link=true, the signed-in user is
# adding Google to their existing account, so a valid session is required.
@router.post("/google/start")
def google_start(body: GoogleStart, request: Request, db=Depends(database)):
    user = current(db, request) if body.link else None
    return start(db, body.browser_secret, user["id"] if user else None)


# Step 2: called by the web app's /api/google/callback route after Google sends
# the browser back. Returns a session token, just like /login.
@router.post("/google/finish")
def google_finish(body: GoogleFinish, request: Request, db=Depends(database)):
    return finish(db, body.state, body.browser_secret, body.code, request)


# --- Internal routes for other services (X-Internal-Key required) -------------


# Booking's notification worker asks for the renter's address to send a booking
# email. Unverified addresses are never returned.
@router.get("/internal/users/{user_id}/email", dependencies=[Depends(internal)])
def notification_address(user_id: str, db=Depends(database)):
    return (
        one(db, "SELECT email FROM users WHERE id=:id AND verified", id=user_id) or {}
    )


# Booking asks for the customer's account when shop staff create a walk-in
# booking. The customer must already have a verified MotoKh account.
@router.post("/internal/renter", dependencies=[Depends(internal)])
def renter_lookup(body: Email, db=Depends(database)):
    result = one(
        db, "SELECT id FROM users WHERE email=:email AND verified", email=body.email
    )
    if not result:
        raise HTTPException(404, "Verified renter account required")
    return result
