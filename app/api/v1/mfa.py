"""MFA routes."""

from fastapi import APIRouter, HTTPException, Request, Response, status

from app.api.deps import CurrentUser, DbSession
from app.api.rate_limit import limiter
from app.mfa.service import (
    consume_backup_code,
    consume_totp,
    disable_mfa,
    generate_backup_codes,
    generate_qr_code,
    generate_secret,
    get_mfa_secret,
    get_totp_uri,
    is_mfa_enabled,
    mark_mfa_verified,
    store_pending_mfa,
)
from app.schemas import MFADisableRequest, MFASetupResponse, MFAStatusResponse, MFAVerifyRequest, MFAVerifyResponse
from app.security import verify_password_for_timing
from app.services.audit_service import record_audit
from app.monitoring.metrics import record_mfa_operation

router = APIRouter(prefix="/mfa", tags=["MFA"])


@router.get("/status", response_model=MFAStatusResponse)
@limiter.limit("30/minute")
def mfa_status(request: Request, response: Response, current_user: CurrentUser, db: DbSession):
    return MFAStatusResponse(enabled=is_mfa_enabled(db, current_user.id))


@router.post("/setup", response_model=MFASetupResponse)
@limiter.limit("3/minute")
def mfa_setup(request: Request, response: Response, current_user: CurrentUser, db: DbSession):
    if is_mfa_enabled(db, current_user.id):
        record_mfa_operation("setup", "failure")
        raise HTTPException(status_code=400, detail="MFA is already enabled")
    secret = generate_secret()
    backup_codes = generate_backup_codes()
    store_pending_mfa(db, current_user, secret, backup_codes)
    record_audit(db, action="mfa_setup_started", user_id=current_user.id, actor_email=current_user.email, request=request)
    record_mfa_operation("setup", "success")
    return MFASetupResponse(secret=secret, qr_code_url=f"data:image/png;base64,{generate_qr_code(get_totp_uri(secret, current_user.email))}", backup_codes=backup_codes)


@router.post("/verify", response_model=MFAVerifyResponse)
@limiter.limit("6/minute")
def mfa_verify(request: Request, response: Response, data: MFAVerifyRequest, current_user: CurrentUser, db: DbSession):
    if is_mfa_enabled(db, current_user.id):
        record_mfa_operation("verify", "failure")
        raise HTTPException(status_code=400, detail="MFA is already enabled")
    mfa = get_mfa_secret(db, current_user.id, for_update=True)
    if not mfa or not mfa.secret:
        record_mfa_operation("verify", "failure")
        raise HTTPException(status_code=400, detail="MFA setup not initiated")
    if not consume_totp(mfa, data.token):
        db.rollback()
        record_mfa_operation("verify", "failure")
        raise HTTPException(status_code=401, detail="Invalid MFA token")
    mark_mfa_verified(db, current_user)
    record_audit(db, action="mfa_enabled", user_id=current_user.id, actor_email=current_user.email, request=request)
    record_mfa_operation("verify", "success")
    return MFAVerifyResponse(success=True)


@router.post("/disable", response_model=MFAVerifyResponse)
@limiter.limit("6/minute")
def mfa_disable(request: Request, response: Response, data: MFADisableRequest, current_user: CurrentUser, db: DbSession):
    if not verify_password_for_timing(data.password, current_user.password_hash):
        record_mfa_operation("disable", "failure")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    mfa = get_mfa_secret(db, current_user.id, for_update=True)
    if not mfa or not is_mfa_enabled(db, current_user.id):
        record_mfa_operation("disable", "failure")
        raise HTTPException(status_code=400, detail="MFA is not enabled")
    if not (consume_totp(mfa, data.token) or consume_backup_code(mfa, data.token)):
        db.rollback()
        record_mfa_operation("disable", "failure")
        raise HTTPException(status_code=401, detail="Invalid MFA token")
    disable_mfa(db, current_user)
    record_audit(db, action="mfa_disabled", user_id=current_user.id, actor_email=current_user.email, request=request)
    record_mfa_operation("disable", "success")
    return MFAVerifyResponse(success=True)
