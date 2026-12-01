"""Request dependencies: authentication, tenant context, RBAC and pagination.

Tenant isolation rule: every organisation-scoped query in the API takes its
``organisation_id`` from the :class:`OrgContext` resolved here, never from a
client-supplied body field.  A caller can only obtain a context for an
organisation in which they hold an active membership.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Callable

from fastapi import Depends, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.errors import AuthenticationError, PermissionDeniedError
from app.core.security import constant_time_compare, hash_token
from app.db.session import get_db
from app.models.core import Organisation, OrganisationMembership, User, UserSession
from app.models.enums import MembershipStatus, Role

SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}
bearer_scheme = HTTPBearer(auto_error=False)


class Permission(StrEnum):
    PRODUCT_READ = "product:read"
    PRODUCT_WRITE = "product:write"
    SBOM_READ = "sbom:read"
    SBOM_WRITE = "sbom:write"
    VULN_READ = "vulnerability:read"
    VULN_SYNC = "vulnerability:sync"
    ASSESSMENT_READ = "assessment:read"
    ASSESSMENT_WRITE = "assessment:write"
    ASSESSMENT_REVIEW = "assessment:review"
    VEX_READ = "vex:read"
    VEX_WRITE = "vex:write"
    EVIDENCE_READ = "evidence:read"
    EVIDENCE_WRITE = "evidence:write"
    COMPLIANCE_READ = "compliance:read"
    COMPLIANCE_WRITE = "compliance:write"
    INCIDENT_READ = "incident:read"
    INCIDENT_WRITE = "incident:write"
    REPORT_APPROVE = "report:approve"
    ORG_ADMIN = "org:admin"
    AUDIT_READ = "audit:read"
    INTEGRATION_WRITE = "integration:write"


READ_ONLY = {
    Permission.PRODUCT_READ,
    Permission.SBOM_READ,
    Permission.VULN_READ,
    Permission.ASSESSMENT_READ,
    Permission.VEX_READ,
    Permission.EVIDENCE_READ,
    Permission.COMPLIANCE_READ,
    Permission.INCIDENT_READ,
}

ROLE_PERMISSIONS: dict[Role, set[Permission]] = {
    Role.VIEWER: set(READ_ONLY),
    Role.SECURITY_ANALYST: READ_ONLY
    | {
        Permission.PRODUCT_WRITE,
        Permission.SBOM_WRITE,
        Permission.VULN_SYNC,
        Permission.ASSESSMENT_WRITE,
        Permission.VEX_WRITE,
        Permission.EVIDENCE_WRITE,
        Permission.INCIDENT_WRITE,
    },
    Role.COMPLIANCE_OFFICER: READ_ONLY
    | {
        Permission.ASSESSMENT_REVIEW,
        Permission.VEX_WRITE,
        Permission.EVIDENCE_WRITE,
        Permission.COMPLIANCE_WRITE,
        Permission.INCIDENT_WRITE,
        Permission.REPORT_APPROVE,
        Permission.AUDIT_READ,
        Permission.PRODUCT_WRITE,
    },
    Role.ORG_ADMIN: set(Permission),
    Role.SUPER_ADMIN: set(Permission),
}


@dataclass(slots=True)
class ClientMeta:
    ip_address: str | None
    user_agent: str | None


@dataclass(slots=True)
class OrgContext:
    user: User
    organisation: Organisation
    role: Role
    membership: OrganisationMembership

    @property
    def organisation_id(self) -> uuid.UUID:
        return self.organisation.id

    def can(self, permission: Permission) -> bool:
        return permission in ROLE_PERMISSIONS.get(self.role, set())


def client_meta(request: Request) -> ClientMeta:
    forwarded = request.headers.get("x-forwarded-for")
    ip = forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else None)
    return ClientMeta(ip_address=ip, user_agent=request.headers.get("user-agent"))


def _extract_token(request: Request) -> tuple[str | None, bool]:
    cookie_token = request.cookies.get(settings.cookie_name)
    if cookie_token:
        return cookie_token, False
    header = request.headers.get("authorization")
    if header and header.lower().startswith("bearer "):
        return header.split(" ", 1)[1].strip(), True
    return None, False


def get_current_session(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)] = None,
) -> UserSession:
    token, from_header = _extract_token(request)
    if token is None and credentials is not None:
        token, from_header = credentials.credentials, True
    if not token:
        raise AuthenticationError("Authentication required")

    session = db.execute(
        select(UserSession).where(UserSession.token_hash == hash_token(token))
    ).scalar_one_or_none()
    if session is None or session.revoked_at is not None:
        raise AuthenticationError("Session is invalid or has been revoked")
    expires = session.expires_at if session.expires_at.tzinfo else session.expires_at.replace(tzinfo=UTC)
    if expires < datetime.now(UTC):
        raise AuthenticationError("Session has expired")

    if request.method not in SAFE_METHODS and not from_header:
        csrf_header = request.headers.get("x-csrf-token")
        if not csrf_header or not constant_time_compare(csrf_header, session.csrf_token):
            raise PermissionDeniedError("CSRF validation failed")
    return session


def get_current_user(
    session: Annotated[UserSession, Depends(get_current_session)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    user = db.get(User, session.user_id)
    if user is None or not user.is_active:
        raise AuthenticationError("User account is not active")
    return user


def get_org_context(
    request: Request,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> OrgContext:
    requested = request.headers.get("x-org-id") or request.query_params.get("org_id")
    query = select(OrganisationMembership, Organisation).join(
        Organisation, Organisation.id == OrganisationMembership.organisation_id
    ).where(
        OrganisationMembership.user_id == user.id,
        OrganisationMembership.status == MembershipStatus.ACTIVE,
    )
    if requested:
        try:
            requested_id = uuid.UUID(str(requested))
        except ValueError as exc:
            raise PermissionDeniedError("Invalid organisation identifier") from exc
        query = query.where(OrganisationMembership.organisation_id == requested_id)
    rows = db.execute(query.order_by(OrganisationMembership.created_at)).all()
    if not rows:
        raise PermissionDeniedError(
            "No active membership in the requested organisation",
            code="tenant_access_denied",
        )
    membership, organisation = rows[0]
    role = Role.SUPER_ADMIN if user.is_superadmin and membership.role != Role.SUPER_ADMIN else membership.role
    return OrgContext(user=user, organisation=organisation, role=role, membership=membership)


def require_permission(permission: Permission) -> Callable[..., OrgContext]:
    def _dependency(context: Annotated[OrgContext, Depends(get_org_context)]) -> OrgContext:
        if not context.can(permission):
            raise PermissionDeniedError(
                f"Role '{context.role.value}' is not permitted to perform this action",
                details={"required_permission": permission.value},
            )
        return context

    return _dependency


def require_roles(*roles: Role) -> Callable[..., OrgContext]:
    def _dependency(context: Annotated[OrgContext, Depends(get_org_context)]) -> OrgContext:
        if context.role not in roles and not context.user.is_superadmin:
            raise PermissionDeniedError("Insufficient role for this action")
        return context

    return _dependency


@dataclass(slots=True)
class PageParams:
    page: int
    page_size: int

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


def page_params(
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 25,
) -> PageParams:
    return PageParams(page=page, page_size=page_size)


def paginate(items: list[Any], total: int, params: PageParams) -> dict[str, Any]:
    pages = (total + params.page_size - 1) // params.page_size if params.page_size else 0
    return {
        "items": items,
        "total": total,
        "page": params.page,
        "page_size": params.page_size,
        "pages": pages,
    }
