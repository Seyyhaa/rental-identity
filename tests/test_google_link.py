import pytest
from fastapi import HTTPException

from app.accounts import google
from app.accounts.service import check_password, password_hash


def test_existing_email_requires_authenticated_google_link(monkeypatch):
    existing_account = "owned-account"
    inserted = []

    def lookup(db, sql, **params):
        return {"id": existing_account} if "FROM users" in sql else None

    monkeypatch.setattr(google, "one", lookup)
    monkeypatch.setattr(
        google, "execute", lambda db, sql, **params: inserted.append(params)
    )
    claims = {"email": "existing@example.test", "sub": "google-subject"}
    with pytest.raises(HTTPException, match="existing MotoKh account"):
        google.resolve_identity(None, claims, None)
    with pytest.raises(HTTPException, match="different MotoKh account"):
        google.resolve_identity(None, claims, "another-account")
    assert inserted == []
    assert google.resolve_identity(None, claims, existing_account) == existing_account
    assert inserted == [{"sub": "google-subject", "user": existing_account}]


def test_password_verification_with_random_salts():
    first = password_hash("example-passphrase")
    second = password_hash("example-passphrase")
    assert first != second
    assert check_password("example-passphrase", first)
    assert not check_password("another-passphrase", first)
