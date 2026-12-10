# Checks the health endpoint and request correlation without starting a server
# or a database: httpx sends the request straight into the FastAPI app.

import asyncio

from httpx import ASGITransport, AsyncClient

from app.main import app


# /health/live answers, and every response carries an X-Request-ID header. That
# ID is what lets us follow one request through the logs of every service.
def test_liveness_and_correlation():
    async def probe():
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            response = await client.get("/health/live")
        assert response.json() == {"status": "live"}
        assert response.headers["x-request-id"]

    asyncio.run(probe())
