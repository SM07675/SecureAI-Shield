"""
SecureAI Shield — Auth Service
Business logic for user authentication and management.
"""

from datetime import datetime, timezone
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.user import User, UserRole
from app.auth.schemas import UserRegister
from app.utils.security import hash_password, verify_password, create_access_token, create_refresh_token
from app.utils.logger import get_logger
from app.config import settings

logger = get_logger("auth")


class AuthService:
    """Authentication and user management service."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def register(self, data: UserRegister) -> User:
        """Register a new user."""
        # Check if email already exists
        existing = await self.db.execute(
            select(User).where(User.email == data.email)
        )
        if existing.scalar_one_or_none():
            raise ValueError("Email already registered")

        # Check if username already exists
        existing = await self.db.execute(
            select(User).where(User.username == data.username)
        )
        if existing.scalar_one_or_none():
            raise ValueError("Username already taken")

        user = User(
            email=data.email,
            username=data.username,
            hashed_password=hash_password(data.password),
            full_name=data.full_name,
            role=UserRole.USER,
            is_active=True,
            is_verified=False,
        )
        self.db.add(user)
        await self.db.flush()
        await self.db.refresh(user)

        logger.info(f"User registered: {user.username} (id={user.id})")
        return user

    async def authenticate(self, username: str, password: str) -> Optional[User]:
        """Authenticate a user by username/email and password."""
        # Try username first, then email
        result = await self.db.execute(
            select(User).where(
                (User.username == username) | (User.email == username)
            )
        )
        user = result.scalar_one_or_none()

        if not user or not verify_password(password, user.hashed_password):
            logger.warning(f"Failed login attempt for: {username}")
            return None

        if not user.is_active:
            logger.warning(f"Login attempt for disabled account: {username}")
            return None

        # Update last login
        user.last_login = datetime.now(timezone.utc)
        await self.db.flush()

        logger.info(f"User authenticated: {user.username}")
        return user

    def create_tokens(self, user: User) -> dict:
        """Create access and refresh tokens for a user."""
        token_data = {
            "sub": str(user.id),
            "username": user.username,
            "role": user.role.value,
        }
        access_token = create_access_token(token_data)
        refresh_token = create_refresh_token(token_data)

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
            "expires_in": settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        }

    async def get_user_by_id(self, user_id: int) -> Optional[User]:
        """Retrieve a user by ID."""
        result = await self.db.execute(select(User).where(User.id == user_id))
        return result.scalar_one_or_none()

    async def get_all_users(self) -> list[User]:
        """Get all users (admin only)."""
        result = await self.db.execute(select(User).order_by(User.created_at.desc()))
        return list(result.scalars().all())

    async def update_user_role(self, user_id: int, role: UserRole) -> Optional[User]:
        """Update a user's role (admin only)."""
        user = await self.get_user_by_id(user_id)
        if not user:
            return None
        user.role = role
        await self.db.flush()
        logger.info(f"User role updated: {user.username} -> {role.value}")
        return user
