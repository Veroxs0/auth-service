"""User routes."""

from fastapi import APIRouter, Depends

from app.api.deps import CurrentUser, DbSession, require_roles
from app.logging_config import get_security_logger
from app.models import User
from app.schemas import UserResponse

security_logger = get_security_logger()

router = APIRouter(prefix="/users", tags=["Users"])


@router.get(
    "/me",
    response_model=UserResponse,
)
def get_current_user_profile(current_user: CurrentUser):
    security_logger.info(
        "profile_accessed",
        extra={"user_id": current_user.id, "email": current_user.email},
    )
    return current_user


@router.get(
    "/admin",
    response_model=UserResponse,
    dependencies=[Depends(require_roles("admin"))],
)
def admin_only(current_user: CurrentUser, db: DbSession):
    security_logger.info(
        "admin_endpoint_accessed",
        extra={"user_id": current_user.id, "role": current_user.role},
    )
    return current_user
