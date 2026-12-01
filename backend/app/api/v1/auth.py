"""Authentication, sessions and organisation membership endpoints."""

from __future__ import annotations

import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import (
    ClientMeta,
    OrgContext,
    Permission,
    client_meta,
    get_current_session,
    get_current_user,
    require_permission,
)
from app.core.config import settings
from app.core.errors import (
    AuthenticationError,
    ConflictError,
    NotFoundError,
    PermissionDeniedError,
    ValidationAppError,
)
from app.core.security import (
    generate_csrf_token,
    generate_session_token,
    hash_password,
    hash_token,
    validate_password_strength,
    verify_password,
)
from app.db.session import get_db
from app.models.core import Organisation, OrganisationMembership, PasswordResetToken, User, UserSession
from app.models.enums import MembershipStatus, Role
from app.schemas.api import (
    AcceptInviteRequest,
    InviteRequest,
    InviteResponse,
    LoginRequest,
    MeResponse,
    MembershipOut,
    MembershipUpdate,
    MessageResponse,
    OrganisationCreate,
    OrganisationOut,
    OrganisationUpdate,
    PasswordChangeRequest,
    PasswordResetConfirm,
    PasswordResetRequest,
    RegisterRequest,
    SessionOut,
    TokenResponse,
    UserOut,
)
from app.services.audit import record_audit, notify
from app.models.enums import NotificationType, Severity

router = APIRouter(prefix="/auth", tags=["authentication"])
org_router = APIRouter(prefix="/organisations", tags=["organisations"])


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return (slug or "organisation")[:90]


def _unique_slug(db: Session, base: str) -> str:
    slug = slugify(base)
    candidate = slug
    while db.execute(select(Organisation.id).where(Organisation.slug == candidate)).first():
        candidate = f"{slug}-{secrets.token_hex(3)}"
    return candidate


def _set_session_cookies(response: Response, token: str, csrf_token: str) -> None:
    max_age = settings.session_ttl_hours * 3600
    response.set_cookie(
        settings.cookie_name,
        token,
        max_age=max_age,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
        domain=settings.cookie_domain,
    )
    response.set_cookie(
        settings.csrf_cookie_name,
        csrf_token,
        max_age=max_age,
        httponly=False,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
        domain=settings.cookie_domain,
    )


def _clear_session_cookies(response: Response) -> None:
    response.delete_cookie(settings.cookie_name, path="/", domain=settings.cookie_domain)
    response.delete_cookie(settings.csrf_cookie_name, path="/", domain=settings.cookie_domain)


def _create_session(
    db: Session, user: User, meta: ClientMeta, request: Request
) -> tuple[UserSession, str]:
    token = generate_session_token()
    session = UserSession(
        user_id=user.id,
        token_hash=hash_token(token),
        csrf_token=generate_csrf_token(),
        expires_at=datetime.now(UTC) + timedelta(hours=settings.session_ttl_hours),
        ip_address=meta.ip_address,
        user_agent=meta.user_agent,
    )
    db.add(session)
    user.last_login_at = datetime.now(UTC)
    user.failed_login_attempts = 0
    user.locked_until = None
    db.flush()
    return session, token


def _active_memberships(db: Session, user_id: uuid.UUID) -> list[tuple[OrganisationMembership, Organisation]]:
    rows = db.execute(
        select(OrganisationMembership, Organisation)
        .join(Organisation, Organisation.id == OrganisationMembership.organisation_id)
        .where(
            OrganisationMembership.user_id == user_id,
            OrganisationMembership.status == MembershipStatus.ACTIVE,
        )
        .order_by(OrganisationMembership.created_at)
    ).tuples().all()
    return list(rows)


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    meta: Annotated[ClientMeta, Depends(client_meta)],
) -> TokenResponse:
    if not settings.allow_registration:
        raise PermissionDeniedError("Self-service registration is disabled")
    errors = validate_password_strength(payload.password)
    if errors:
        raise ValidationAppError("Password does not meet the policy", details=errors)
    if db.execute(select(User.id).where(User.email == payload.email)).first():
        raise ConflictError("An account with this email already exists")

    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password),
        full_name=payload.full_name.strip(),
    )
    db.add(user)
    db.flush()

    organisation = Organisation(
        name=(payload.organisation_name or f"{payload.full_name.strip()}'s organisation").strip(),
        slug=_unique_slug(db, payload.organisation_name or payload.full_name),
        created_by_id=user.id,
    )
    db.add(organisation)
    db.flush()
    membership = OrganisationMembership(
        organisation_id=organisation.id,
        user_id=user.id,
        role=Role.ORG_ADMIN,
        status=MembershipStatus.ACTIVE,
        joined_at=datetime.now(UTC),
    )
    db.add(membership)
    record_audit(
        db,
        organisation_id=organisation.id,
        actor=user,
        action="auth.register",
        entity_type="user",
        entity_id=user.id,
        ip_address=meta.ip_address,
        user_agent=meta.user_agent,
    )
    session, token = _create_session(db, user, meta, request)
    db.commit()
    _set_session_cookies(response, token, session.csrf_token)
    expires = session.expires_at if session.expires_at.tzinfo else session.expires_at.replace(tzinfo=UTC)
    return TokenResponse(
        csrf_token=session.csrf_token,
        expires_at=expires,
        user=UserOut.model_validate(user),
        organisation=OrganisationOut.model_validate(organisation),
        role=membership.role,
    )


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    meta: Annotated[ClientMeta, Depends(client_meta)],
) -> TokenResponse:
    user = db.execute(select(User).where(User.email == payload.email)).scalar_one_or_none()
    now = datetime.now(UTC)
    if user is None:
        verify_password(payload.password, None)
        raise AuthenticationError("Invalid email or password")
    if user.locked_until and (user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=UTC)) > now:
        raise AuthenticationError("Account temporarily locked after repeated failed sign-ins")

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.max_failed_logins:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            user.failed_login_attempts = 0
        record_audit(
            db,
            organisation_id=None,
            actor=user,
            action="auth.login_failed",
            entity_type="user",
            entity_id=user.id,
            ip_address=meta.ip_address,
            user_agent=meta.user_agent,
        )
        db.commit()
        raise AuthenticationError("Invalid email or password")

    if not user.is_active:
        raise AuthenticationError("Account is disabled")

    memberships = _active_memberships(db, user.id)
    if payload.organisation_id is not None:
        memberships = [m for m in memberships if m[0].organisation_id == payload.organisation_id]
        if not memberships:
            raise PermissionDeniedError("No active membership in the requested organisation")

    session, token = _create_session(db, user, meta, request)
    record_audit(
        db,
        organisation_id=memberships[0][0].organisation_id if memberships else None,
        actor=user,
        action="auth.login",
        entity_type="user",
        entity_id=user.id,
        ip_address=meta.ip_address,
        user_agent=meta.user_agent,
    )
    db.commit()
    _set_session_cookies(response, token, session.csrf_token)
    organisation = memberships[0][1] if memberships else None
    role = memberships[0][0].role if memberships else None
    expires = session.expires_at if session.expires_at.tzinfo else session.expires_at.replace(tzinfo=UTC)
    return TokenResponse(
        csrf_token=session.csrf_token,
        expires_at=expires,
        user=UserOut.model_validate(user),
        organisation=OrganisationOut.model_validate(organisation) if organisation else None,
        role=role,
    )


@router.post("/logout", response_model=MessageResponse)
def logout(
    response: Response,
    session: Annotated[UserSession, Depends(get_current_session)],
    db: Annotated[Session, Depends(get_db)],
    meta: Annotated[ClientMeta, Depends(client_meta)],
) -> MessageResponse:
    session.revoked_at = datetime.now(UTC)
    record_audit(
        db,
        organisation_id=None,
        actor=db.get(User, session.user_id),
        action="auth.logout",
        entity_type="session",
        entity_id=session.id,
        ip_address=meta.ip_address,
        user_agent=meta.user_agent,
    )
    db.commit()
    _clear_session_cookies(response)
    return MessageResponse(message="Signed out")


@router.get("/me", response_model=MeResponse)
def me(
    request: Request,
    user: Annotated[User, Depends(get_current_user)],
    session: Annotated[UserSession, Depends(get_current_session)],
    db: Annotated[Session, Depends(get_db)],
) -> MeResponse:
    memberships = _active_memberships(db, user.id)
    requested = request.headers.get("x-org-id")
    selected = None
    if requested:
        selected = next((m for m in memberships if str(m[0].organisation_id) == requested), None)
    selected = selected or (memberships[0] if memberships else None)
    role = None
    if selected:
        role = Role.SUPER_ADMIN if user.is_superadmin and selected[0].role != Role.SUPER_ADMIN else selected[0].role
    return MeResponse(
        user=UserOut.model_validate(user),
        organisation=OrganisationOut.model_validate(selected[1]) if selected else None,
        role=role,
        memberships=[MembershipOut.model_validate(m[0]) for m in memberships],
        organisations=[OrganisationOut.model_validate(m[1]) for m in memberships],
        csrf_token=session.csrf_token,
    )


@router.get("/sessions", response_model=list[SessionOut])
def list_sessions(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> list[SessionOut]:
    sessions = db.execute(
        select(UserSession)
        .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
        .order_by(UserSession.created_at.desc())
    ).scalars().all()
    return [SessionOut.model_validate(item) for item in sessions]


@router.delete("/sessions/{session_id}", response_model=MessageResponse)
def revoke_session(
    session_id: uuid.UUID,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> MessageResponse:
    target = db.get(UserSession, session_id)
    if target is None or target.user_id != user.id:
        raise NotFoundError("Session not found")
    target.revoked_at = datetime.now(UTC)
    db.commit()
    return MessageResponse(message="Session revoked")


@router.post("/password/change", response_model=MessageResponse)
def change_password(
    payload: PasswordChangeRequest,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    meta: Annotated[ClientMeta, Depends(client_meta)],
) -> MessageResponse:
    if not verify_password(payload.current_password, user.password_hash):
        raise AuthenticationError("Current password is incorrect")
    errors = validate_password_strength(payload.new_password)
    if errors:
        raise ValidationAppError("Password does not meet the policy", details=errors)
    user.password_hash = hash_password(payload.new_password)
    now = datetime.now(UTC)
    for session in db.execute(
        select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
    ).scalars():
        session.revoked_at = now
    record_audit(
        db,
        organisation_id=None,
        actor=user,
        action="auth.password_changed",
        entity_type="user",
        entity_id=user.id,
        ip_address=meta.ip_address,
        user_agent=meta.user_agent,
    )
    db.commit()
    return MessageResponse(message="Password changed. All sessions have been revoked.")


@router.post("/password/reset/request", response_model=MessageResponse)
def request_password_reset(
    payload: PasswordResetRequest,
    db: Annotated[Session, Depends(get_db)],
) -> MessageResponse:
    user = db.execute(select(User).where(User.email == payload.email)).scalar_one_or_none()
    if user is None:
        # Do not disclose account existence.
        return MessageResponse(message="If the account exists, a reset link has been issued.")
    token = generate_session_token()
    db.add(
        PasswordResetToken(
            user_id=user.id,
            token_hash=hash_token(token),
            expires_at=datetime.now(UTC) + timedelta(hours=2),
        )
    )
    record_audit(
        db,
        organisation_id=None,
        actor=user,
        action="auth.password_reset_requested",
        entity_type="user",
        entity_id=user.id,
    )
    db.commit()
    message = "If the account exists, a reset link has been issued."
    if not settings.email_enabled:
        message += f" Email delivery is disabled; development reset token: {token}"
    return MessageResponse(message=message)


@router.post("/password/reset/confirm", response_model=MessageResponse)
def confirm_password_reset(
    payload: PasswordResetConfirm,
    db: Annotated[Session, Depends(get_db)],
) -> MessageResponse:
    record = db.execute(
        select(PasswordResetToken).where(
            PasswordResetToken.token_hash == hash_token(payload.token),
            PasswordResetToken.used_at.is_(None),
        )
    ).scalar_one_or_none()
    if record is None:
        raise ValidationAppError("Reset token is invalid or already used")
    expires = record.expires_at if record.expires_at.tzinfo else record.expires_at.replace(tzinfo=UTC)
    if expires < datetime.now(UTC):
        raise ValidationAppError("Reset token has expired")
    errors = validate_password_strength(payload.new_password)
    if errors:
        raise ValidationAppError("Password does not meet the policy", details=errors)
    user = db.get(User, record.user_id)
    if user is None:
        raise NotFoundError("User not found")
    user.password_hash = hash_password(payload.new_password)
    user.failed_login_attempts = 0
    user.locked_until = None
    record.used_at = datetime.now(UTC)
    for session in db.execute(
        select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
    ).scalars():
        session.revoked_at = datetime.now(UTC)
    record_audit(
        db,
        organisation_id=None,
        actor=user,
        action="auth.password_reset_completed",
        entity_type="user",
        entity_id=user.id,
    )
    db.commit()
    return MessageResponse(message="Password has been reset")


# ---------------------------------------------------------------------------
# Organisations
# ---------------------------------------------------------------------------
@org_router.get("", response_model=list[OrganisationOut])
def list_organisations(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> list[OrganisationOut]:
    return [OrganisationOut.model_validate(m[1]) for m in _active_memberships(db, user.id)]


@org_router.post("", response_model=OrganisationOut, status_code=status.HTTP_201_CREATED)
def create_organisation(
    payload: OrganisationCreate,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    meta: Annotated[ClientMeta, Depends(client_meta)],
) -> OrganisationOut:
    organisation = Organisation(
        name=payload.name.strip(),
        slug=_unique_slug(db, payload.name),
        description=payload.description,
        created_by_id=user.id,
    )
    db.add(organisation)
    db.flush()
    db.add(
        OrganisationMembership(
            organisation_id=organisation.id,
            user_id=user.id,
            role=Role.ORG_ADMIN,
            status=MembershipStatus.ACTIVE,
            joined_at=datetime.now(UTC),
        )
    )
    record_audit(
        db,
        organisation_id=organisation.id,
        actor=user,
        action="organisation.created",
        entity_type="organisation",
        entity_id=organisation.id,
        changes={"name": organisation.name},
        ip_address=meta.ip_address,
        user_agent=meta.user_agent,
    )
    db.commit()
    return OrganisationOut.model_validate(organisation)


@org_router.patch("", response_model=OrganisationOut)
def update_organisation(
    payload: OrganisationUpdate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.ORG_ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> OrganisationOut:
    organisation = context.organisation
    if payload.name is not None:
        organisation.name = payload.name.strip()
    if payload.description is not None:
        organisation.description = payload.description
    record_audit(
        db,
        organisation_id=organisation.id,
        actor=context.user,
        action="organisation.updated",
        entity_type="organisation",
        entity_id=organisation.id,
        changes=payload.model_dump(exclude_unset=True),
    )
    db.commit()
    return OrganisationOut.model_validate(organisation)


@org_router.get("/members", response_model=list[MembershipOut])
def list_members(
    context: Annotated[OrgContext, Depends(require_permission(Permission.ORG_ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> list[MembershipOut]:
    memberships = db.execute(
        select(OrganisationMembership).where(
            OrganisationMembership.organisation_id == context.organisation_id
        )
    ).scalars().all()
    return [MembershipOut.model_validate(item) for item in memberships]


@org_router.post("/members/invite", response_model=InviteResponse, status_code=status.HTTP_201_CREATED)
def invite_member(
    payload: InviteRequest,
    context: Annotated[OrgContext, Depends(require_permission(Permission.ORG_ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> InviteResponse:
    existing_user = db.execute(select(User).where(User.email == payload.email)).scalar_one_or_none()
    if existing_user is not None:
        existing_membership = db.execute(
            select(OrganisationMembership).where(
                OrganisationMembership.organisation_id == context.organisation_id,
                OrganisationMembership.user_id == existing_user.id,
            )
        ).scalar_one_or_none()
        if existing_membership is not None:
            raise ConflictError("This user is already a member of the organisation")
    else:
        pending = db.execute(
            select(OrganisationMembership).where(
                OrganisationMembership.organisation_id == context.organisation_id,
                OrganisationMembership.invited_email == payload.email,
                OrganisationMembership.status == MembershipStatus.INVITED,
            )
        ).scalar_one_or_none()
        if pending is not None:
            raise ConflictError("An invitation is already pending for this email")

    token = generate_session_token()
    membership = OrganisationMembership(
        organisation_id=context.organisation_id,
        user_id=existing_user.id if existing_user else None,
        role=payload.role,
        status=MembershipStatus.ACTIVE if existing_user else MembershipStatus.INVITED,
        invited_email=payload.email,
        invite_token_hash=hash_token(token) if not existing_user else None,
        invited_by_id=context.user.id,
        joined_at=datetime.now(UTC) if existing_user else None,
    )
    db.add(membership)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="organisation.member_invited",
        entity_type="membership",
        entity_id=membership.id,
        changes={"email": payload.email, "role": payload.role.value},
    )
    notify(
        db,
        organisation_id=context.organisation_id,
        notification_type=NotificationType.SYSTEM,
        severity=Severity.LOW,
        title=f"Invitation created for {payload.email}",
        message=f"{context.user.full_name} invited {payload.email} as {payload.role.value}.",
        link="/settings/users",
    )
    db.commit()
    return InviteResponse(
        membership=MembershipOut.model_validate(membership),
        invite_token=None if existing_user or settings.email_enabled else token,
    )


@org_router.patch("/members/{membership_id}", response_model=MembershipOut)
def update_member_role(
    membership_id: uuid.UUID,
    payload: MembershipUpdate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.ORG_ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> MembershipOut:
    membership = db.get(OrganisationMembership, membership_id)
    if membership is None or membership.organisation_id != context.organisation_id:
        raise NotFoundError("Membership not found")
    if payload.role is Role.SUPER_ADMIN:
        raise ValidationAppError("Super admin cannot be granted through the organisation API")
    if membership.user_id == context.user.id and payload.role != Role.ORG_ADMIN:
        admins = db.execute(
            select(func.count())
            .select_from(OrganisationMembership)
            .where(
                OrganisationMembership.organisation_id == context.organisation_id,
                OrganisationMembership.role == Role.ORG_ADMIN,
                OrganisationMembership.status == MembershipStatus.ACTIVE,
            )
        ).scalar_one()
        if admins <= 1:
            raise ValidationAppError("The last organisation admin cannot demote themselves")
    membership.role = payload.role
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="organisation.member_role_changed",
        entity_type="membership",
        entity_id=membership.id,
        changes={"role": payload.role.value},
    )
    db.commit()
    return MembershipOut.model_validate(membership)


@org_router.delete("/members/{membership_id}", response_model=MessageResponse)
def remove_member(
    membership_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.ORG_ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> MessageResponse:
    membership = db.get(OrganisationMembership, membership_id)
    if membership is None or membership.organisation_id != context.organisation_id:
        raise NotFoundError("Membership not found")
    if membership.user_id == context.user.id:
        raise ValidationAppError("You cannot remove your own membership")
    db.delete(membership)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="organisation.member_removed",
        entity_type="membership",
        entity_id=membership_id,
    )
    db.commit()
    return MessageResponse(message="Membership removed")


@router.post("/invitations/accept", response_model=TokenResponse)
def accept_invitation(
    payload: AcceptInviteRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    meta: Annotated[ClientMeta, Depends(client_meta)],
) -> TokenResponse:
    membership = db.execute(
        select(OrganisationMembership).where(
            OrganisationMembership.invite_token_hash == hash_token(payload.token),
            OrganisationMembership.status == MembershipStatus.INVITED,
        )
    ).scalar_one_or_none()
    if membership is None:
        raise ValidationAppError("Invitation is invalid or already used")

    user = db.get(User, membership.user_id) if membership.user_id else None
    if user is None:
        if not membership.invited_email:
            raise ValidationAppError("Invitation has no target email")
        if not payload.password or not payload.full_name:
            raise ValidationAppError("Password and full name are required to accept the invitation")
        errors = validate_password_strength(payload.password)
        if errors:
            raise ValidationAppError("Password does not meet the policy", details=errors)
        existing = db.execute(select(User).where(User.email == membership.invited_email)).scalar_one_or_none()
        if existing is not None:
            user = existing
        else:
            user = User(
                email=membership.invited_email,
                password_hash=hash_password(payload.password),
                full_name=payload.full_name.strip(),
            )
            db.add(user)
            db.flush()
    membership.user_id = user.id
    membership.status = MembershipStatus.ACTIVE
    membership.invite_token_hash = None
    membership.joined_at = datetime.now(UTC)
    record_audit(
        db,
        organisation_id=membership.organisation_id,
        actor=user,
        action="organisation.invitation_accepted",
        entity_type="membership",
        entity_id=membership.id,
        ip_address=meta.ip_address,
        user_agent=meta.user_agent,
    )
    session, token = _create_session(db, user, meta, request)
    db.commit()
    _set_session_cookies(response, token, session.csrf_token)
    organisation = db.get(Organisation, membership.organisation_id)
    expires = session.expires_at if session.expires_at.tzinfo else session.expires_at.replace(tzinfo=UTC)
    return TokenResponse(
        csrf_token=session.csrf_token,
        expires_at=expires,
        user=UserOut.model_validate(user),
        organisation=OrganisationOut.model_validate(organisation) if organisation else None,
        role=membership.role,
    )
