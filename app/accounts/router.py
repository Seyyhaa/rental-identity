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
    token = issue(db, "verify", address, user_id) if user else None
    db.commit()
    send_link("verify", address, token)
    return {"accepted": True}


@router.post("/login")
def login(body: Credentials, db=Depends(database)):
    user = one(db, "SELECT id,password FROM users WHERE email=:email", email=body.email)
    if not check_password(body.password, user["password"] if user else None):
        raise HTTPException(401, "Invalid credentials")
    result = new_session(db, user["id"])
    db.commit()
    return result


@router.get("/me")
def me(request: Request, db=Depends(database)):
    return current(db, request)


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


@router.post("/verify")
def verify(body: Token, db=Depends(database)):
    link = consume(db, "verify", body.token)
    execute(db, "UPDATE users SET verified=true WHERE id=:id", id=link["user_id"])
    db.commit()
    return {"verified": True}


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


@router.get("/admin/shops")
def shops(request: Request, db=Depends(database)):
    admin(current(db, request))
    return many(db, "SELECT * FROM tenants ORDER BY name,id")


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


@router.get("/shops/{tenant}/status")
def shop_status(tenant: str, db=Depends(database)):
    return one(db, "SELECT status FROM tenants WHERE id=:id", id=tenant) or {
        "status": "missing"
    }


@router.post("/shops/{tenant}/invite", status_code=202)
def invite(tenant: str, body: Invite, request: Request, db=Depends(database)):
    from app.core import staff

    user = current(db, request)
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
    shop = one(db, "SELECT name FROM tenants WHERE id=:tenant", tenant=tenant)
    db.commit()
    send_link(
        "invite",
        body.email,
        token,
        {"shop": shop["name"] if shop else None, "role": body.role},
    )
    return {"accepted": True}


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


@router.post("/google/start")
def google_start(body: GoogleStart, request: Request, db=Depends(database)):
    user = current(db, request) if body.link else None
    return start(db, body.browser_secret, user["id"] if user else None)


@router.post("/google/finish")
def google_finish(body: GoogleFinish, request: Request, db=Depends(database)):
    return finish(db, body.state, body.browser_secret, body.code, request)


@router.get("/internal/users/{user_id}/email", dependencies=[Depends(internal)])
def notification_address(user_id: str, db=Depends(database)):
    return (
        one(db, "SELECT email FROM users WHERE id=:id AND verified", id=user_id) or {}
    )


@router.post("/internal/renter", dependencies=[Depends(internal)])
def renter_lookup(body: Email, db=Depends(database)):
    result = one(
        db, "SELECT id FROM users WHERE email=:email AND verified", email=body.email
    )
    if not result:
        raise HTTPException(404, "Verified renter account required")
    return result
