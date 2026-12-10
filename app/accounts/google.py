# Google sign-in using OpenID Connect with PKCE.
#
# The whole flow:
#   1. The browser asks the web app to start. The web proxy creates a random
#      "browser secret", keeps it in a 10-minute HttpOnly cookie (motokh_google)
#      and sends it to start() below.
#   2. start() saves a state value, a PKCE verifier and a nonce, then returns the
#      Google sign-in URL. The browser goes to Google.
#   3. Google sends the browser back to the web app's /api/google/callback with a
#      code and the state. The web app passes them, plus the browser secret from
#      the cookie, to finish() below.
#   4. finish() checks that the state belongs to this browser, exchanges the code
#      with Google, verifies the ID token, then signs the user in.
# Each check stops a different attack: the state plus browser secret stop a
# sign-in from being started in another browser, PKCE stops a stolen code from
# being exchanged, and the nonce stops an old ID token from being replayed.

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


# Reads the Google client settings. Without them Google sign-in is switched off
# (503), while password sign-in keeps working. The redirect URI must match the
# one registered in the Google Cloud console exactly.
def configuration():
    client = os.getenv("GOOGLE_CLIENT_ID")
    if not client or not os.getenv("GOOGLE_CLIENT_SECRET"):
        raise HTTPException(503, "Google sign-in is unavailable")
    return (
        client,
        os.environ["GOOGLE_CLIENT_SECRET"],
        os.environ["APP_ORIGIN"] + "/api/google/callback",
    )


# Step 2 of the flow. link_user is set when a signed-in user is adding Google to
# their existing account; otherwise it is None.
def start(db, browser_secret, link_user):
    client, _, redirect = configuration()
    # Three independent random values: state (ties Google's reply to this
    # attempt), verifier (PKCE secret, kept on the server) and nonce (must come
    # back inside the ID token).
    state, verifier, nonce = (secrets.token_urlsafe(32) for _ in range(3))
    # Google only ever sees the SHA-256 "challenge" of the verifier.
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .decode()
        .rstrip("=")
    )
    # The attempt is valid for 10 minutes. State and browser secret are stored
    # as digests, like every other token in this service.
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


# Decides which MotoKh account a verified Google identity belongs to:
#   - Google account already linked: that user (409 if linking it to someone else).
#   - Linking from a signed-in account: link to that account, unless the Google
#     email belongs to a different MotoKh account (409).
#   - Email already used by a password account: refuse (409). The user must sign
#     in with the password first and then link Google. Without this rule, anyone
#     controlling a Google account with that email could take over the account.
#   - Otherwise: create a new account. It has no password and starts unverified.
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


# Step 4 of the flow. Returns a session token, like /login.
def finish(db, state, browser_secret, code, request):
    client, secret, redirect = configuration()
    # Take the saved attempt and delete it in one statement, so it can be used
    # only once. It must match both the state and this browser's secret, and
    # must not be older than 10 minutes.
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
    # A linking attempt must finish in the same account that started it.
    if flow["link_user"] and current(db, request)["id"] != flow["link_user"]:
        raise HTTPException(403, "Start linking from your signed-in account")
    # End the open transaction before calling Google, so no database connection
    # or lock is held while waiting for another server.
    db.rollback()
    try:
        # Server-to-server exchange of the code. Google checks the PKCE verifier
        # against the challenge sent in start().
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
        # Checks the ID token's signature against Google's public keys, its
        # expiry, and that it was issued for our client (audience).
        claims = verify_oauth2_token(
            token["id_token"], partial(GoogleRequest(), timeout=8), audience=client
        )
        # Extra checks: the nonce must be the one from start() (compared in
        # constant time), the token must be meant for our client, and Google must
        # say the email address is verified.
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
        # Another request linked or created the same account at the same moment.
        raise HTTPException(
            409, "Google account changed, restart sign-in or linking"
        ) from None
    return result
