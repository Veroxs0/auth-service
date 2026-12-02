"""Authentication routes."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import Response
from fastapi.security import HTTPAuthorizationCredentials

from app.api.deps import CurrentUser, DbSession
from app.api.rate_limit import limiter
from app.logging_config import get_security_logger
from app.schemas import (
    ChangePasswordRequest,
    LoginMfaRequest,
    LoginRequest,
    RefreshRequest,
    RegisterRequest,
    TokenResponse,
    UserResponse,
)
from app.security import bearer_scheme
from app.services.auth_service import (
    authenticate_user,
    change_password,
    complete_mfa_login,
    logout_user,
    refresh_access_token,
    register_user,
    revoke_all_sessions,
)

security_logger = get_security_logger()

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
@limiter.limit("30/minute")
def register(request: Request, response: Response, data: RegisterRequest, db: DbSession):
    return register_user(db, data, request)


@router.post(
    "/login",
    response_model=TokenResponse,
)
@limiter.limit("20/minute")
def login(request: Request, response: Response, data: LoginRequest, db: DbSession):
    return authenticate_user(db, data.email, data.password, request)


@router.post(
    "/login/mfa",
    response_model=TokenResponse,
)
@limiter.limit("6/minute")
def login_mfa(request: Request, response: Response, data: LoginMfaRequest, db: DbSession):
    return complete_mfa_login(db, data, request)


@router.post(
    "/refresh",
    response_model=TokenResponse,
)
@limiter.limit("30/minute")
def refresh(request: Request, response: Response, data: RefreshRequest, db: DbSession):
    return refresh_access_token(db, data, request)


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
)
@limiter.limit("30/minute")
def logout(
    request: Request,
    data: RefreshRequest,
    db: DbSession,
    current_user: CurrentUser,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
):
    # CurrentUser makes the access token mandatory and validates it before
    # the refresh token is revoked. Both credentials must belong to this user.
    access_token = credentials.credentials if credentials and credentials.scheme.lower() == "bearer" else None
    if access_token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    logout_user(db, data, access_token, current_user.id, request)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
@limiter.limit("10/minute")
def logout_all(request: Request, current_user: CurrentUser, db: DbSession):
    revoke_all_sessions(db, current_user, request)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/change-password", status_code=status.HTTP_204_NO_CONTENT)
@limiter.limit("5/minute")
def update_password(
    request: Request,
    data: ChangePasswordRequest,
    current_user: CurrentUser,
    db: DbSession,
):
    change_password(db, current_user, data, request)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
