# MotoKh Identity

Independent FastAPI service. Owns `identity_db` and its migrations. Set the variables listed in `.env.example` before starting.

```sh
python -m pip install -r requirements.lock
alembic upgrade head
uvicorn app.main:app --port 8001 --no-access-log
ruff check .
pytest -q
```

The service exposes `/health/live`, `/health/ready` and `/metrics`. APIs are versioned under `/v1`. See the sibling rental-global repository for integration and release instructions.

Google requires a Web OAuth client with the exact `$APP_ORIGIN/api/google/callback` redirect URI. Password login, verification and reset share opaque sessions in the service database. A verified user can submit a shop. Use `python -m app.admin EMAIL` on the host to grant platform access to an already verified account. `python -m app.seed` requires explicit demo mode.
