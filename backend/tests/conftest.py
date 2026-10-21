"""
SecureAI Shield — Pytest Configuration & Test Fixtures
"""

import pytest
import asyncio
from typing import AsyncGenerator
from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker

from app.main import app
from app.database import Base, get_db
from app import database as app_db
from app import models as app_models
from app.auth.service import AuthService
from app.auth.schemas import UserRegister

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"

test_engine = create_async_engine(TEST_DATABASE_URL, echo=False)
test_session_factory = async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)
app_db.async_session_factory = test_session_factory


async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
    async with test_session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


app.dependency_overrides[get_db] = override_get_db




@pytest.fixture(autouse=True)
async def init_test_db():
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest.fixture
async def client() -> AsyncGenerator[AsyncClient, None]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.fixture
async def test_user(client: AsyncClient):
    """Register and return a test user with token."""
    res = await client.post(
        "/api/auth/register",
        json={
            "email": "analyst@secureai.com",
            "username": "test_analyst",
            "password": "Password123!",
            "full_name": "Test Analyst",
        },
    )
    login_res = await client.post(
        "/api/auth/login",
        json={
            "username": "test_analyst",
            "password": "Password123!",
        },
    )
    token = login_res.json()["access_token"]
    return {"token": token, "username": "test_analyst"}
