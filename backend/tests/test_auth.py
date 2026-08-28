"""
Authentication & Authorization Tests
"""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_register_and_login(client: AsyncClient):
    # Register
    reg_res = await client.post(
        "/api/auth/register",
        json={
            "email": "user1@secureai.com",
            "username": "user1",
            "password": "SecurePassword123!",
            "full_name": "Test User",
        },
    )
    assert reg_res.status_code == 201
    assert reg_res.json()["username"] == "user1"

    # Login
    login_res = await client.post(
        "/api/auth/login",
        json={"username": "user1", "password": "SecurePassword123!"},
    )
    assert login_res.status_code == 200
    data = login_res.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"


@pytest.mark.asyncio
async def test_login_invalid_credentials(client: AsyncClient):
    res = await client.post(
        "/api/auth/login",
        json={"username": "nonexistent", "password": "WrongPassword123!"},
    )
    assert res.status_code == 401
