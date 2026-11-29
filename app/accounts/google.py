import base64
import hashlib
import hmac
import os
import secrets
from functools import partial
from urllib.parse import urlencode

import httpx
from fastapi import HTTPException
from google.auth.exceptions import GoogleAuthError
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2.id_token import verify_oauth2_token
from sqlalchemy.exc import IntegrityError

from app.accounts.service import current, digest, new_session
from app.core import execute, one, uid


def configuration():
    client = os.getenv("GOOGLE_CLIENT_ID")
    if not client or not os.getenv("GOOGLE_CLIENT_SECRET"):
        raise HTTPException(503, "Google sign-in is unavailable")
    return (
        client,
        os.environ["GOOGLE_CLIENT_SECRET"],
        os.environ["APP_ORIGIN"] + "/api/google/callback",
    )


def start(db, browser_secret, link_user):
    client, _, redirect = configuration()
    state, verifier, nonce = (secrets.token_urlsafe(32) for _ in range(3))
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .decode()
        .rstrip("=")
    )
    execute(
        db,
        """
        INSERT INTO oauth_states VALUES (:state,:browser,:nonce,:verifier,:user,now()+interval '10 minutes')
    """,
        state=digest(state),
        browser=digest(browser_secret),
        nonce=nonce,
        verifier=verifier,
        user=link_user,
    )
    db.commit()
    query = urlencode(
        {
            "client_id": client,
            "redirect_uri": redirect,
            "response_type": "code",
            "scope": "openid email",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    return {"url": "https://accounts.google.com/o/oauth2/v2/auth?" + query}


def resolve_identity(db, claims, link_user):
    subject = claims["sub"]
    email = claims["email"].strip().lower()
    found = one(
        db,
        "SELECT user_id FROM identities WHERE provider='google' AND subject=:sub",
        sub=subject,
    )
    if found:
        if link_user and found["user_id"] != link_user:
            raise HTTPException(409, "Google account already linked")
        return found["user_id"]
    existing = one(db, "SELECT id FROM users WHERE email=:email", email=email)
    if link_user:
        if existing and existing["id"] != link_user:
            raise HTTPException(
                409, "Google email belongs to a different MotoKh account"
            )
        user_id = link_user
    elif existing:
        raise HTTPException(
            409, "Sign in with your existing MotoKh account, then link Google"
        )
    else:
        user_id = uid()
        execute(
            db,
            "INSERT INTO users(id,email) VALUES (:id,:email)",
            id=user_id,
            email=email,
        )
    execute(
        db,
        "INSERT INTO identities VALUES ('google',:sub,:user)",
        sub=subject,
        user=user_id,
    )
    return user_id


def finish(db, state, browser_secret, code, request):
    client, secret, redirect = configuration()
    flow = one(
        db,
        """
        DELETE FROM oauth_states WHERE digest=:state AND browser_digest=:browser
        AND expires_at>now() RETURNING *
    """,
        state=digest(state),
        browser=digest(browser_secret),
    )
    db.commit()
    if not flow:
        raise HTTPException(400, "Google sign-in expired")
    if flow["link_user"] and current(db, request)["id"] != flow["link_user"]:
        raise HTTPException(403, "Start linking from your signed-in account")
    db.rollback()
    try:
        token = (
            httpx.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": client,
                    "client_secret": secret,
                    "code": code,
                    "redirect_uri": redirect,
                    "grant_type": "authorization_code",
                    "code_verifier": flow["verifier"],
                },
                timeout=8,
            )
            .raise_for_status()
            .json()
        )
        claims = verify_oauth2_token(
            token["id_token"], partial(GoogleRequest(), timeout=8), audience=client
        )
        nonce = claims.get("nonce", "")
        if (
            not isinstance(nonce, str)
            or not nonce.isascii()
            or not hmac.compare_digest(nonce, flow["nonce"])
            or claims.get("azp", client) != client
            or not claims.get("sub")
            or claims.get("email_verified") is not True
            or not claims.get("email")
        ):
            raise ValueError("Unexpected Google claims")
    except (httpx.HTTPError, GoogleAuthError, ValueError, KeyError):
        raise HTTPException(400, "Google response could not be verified") from None
    try:
        user = resolve_identity(db, claims, flow["link_user"])
        result = new_session(db, user)
        db.commit()
    except IntegrityError:
        raise HTTPException(
            409, "Google account changed, restart sign-in or linking"
        ) from None
    return result
