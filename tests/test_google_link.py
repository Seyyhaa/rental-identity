# Unit tests for the account-linking rules in google.py and for password hashing.
# No database is needed: the SQL helpers are replaced with small fakes.

import pytest
from fastapi import HTTPException

from app.accounts import google
from app.accounts.service import check_password, password_hash


# Protects against account takeover: a Google sign-in whose email already
# belongs to a MotoKh account must not get into that account, unless the owner
# is signed in and links Google themselves.
def test_existing_email_requires_authenticated_google_link(monkeypatch):
    existing_account = "owned-account"
    inserted = []

    # Fake database: the email always belongs to existing_account, and no Google
    # identity is linked yet.
    def lookup(db, sql, **params):
        return {"id": existing_account} if "FROM users" in sql else None

    monkeypatch.setattr(google, "one", lookup)
    monkeypatch.setattr(
        google, "execute", lambda db, sql, **params: inserted.append(params)
    )
    claims = {"email": "existing@example.test", "sub": "google-subject"}
    # Not signed in: refused.
    with pytest.raises(HTTPException, match="existing MotoKh account"):
        google.resolve_identity(None, claims, None)
    # Signed in as someone else: refused.
    with pytest.raises(HTTPException, match="different MotoKh account"):
        google.resolve_identity(None, claims, "another-account")
    # Nothing was written by the two refused attempts.
    assert inserted == []
    # Signed in as the owner of that email: linked.
    assert google.resolve_identity(None, claims, existing_account) == existing_account
    assert inserted == [{"sub": "google-subject", "user": existing_account}]


# Each hash gets its own random salt, so two users with the same password have
# different hashes, and only the right password matches.
def test_password_verification_with_random_salts():
    first = password_hash("example-passphrase")
    second = password_hash("example-passphrase")
    assert first != second
    assert check_password("example-passphrase", first)
    assert not check_password("another-passphrase", first)
