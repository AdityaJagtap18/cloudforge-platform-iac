"""
Server-verified authentication, session management, RBAC enforcement,
and user administration for CloudForge-IaC.
"""

from dataclasses import dataclass
import hashlib
import secrets
import time
import uuid
import re
from typing import Any, Dict, List, Optional, Set

from src.services.persistence import CloudForgeStore, hash_password, verify_password
from src.utils.errors import AuthenticationError, AuthorizationError, ValidationError
from src.utils.provenance import utc_now_iso


@dataclass(frozen=True)
class ActorContext:
    user_id: str
    username: str
    email: str
    role_name: str
    permissions: frozenset


class AuthService:
    """Authenticates credentials, issues SHA-256-hashed session tokens, and resolves ActorContext."""

    SESSION_TTL_SECONDS = 8 * 3600
    MAX_FAILED_ATTEMPTS = 5
    LOCKOUT_SECONDS = 300

    def __init__(self, store: CloudForgeStore):
        self.store = store

    @staticmethod
    def _hash_token(raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    def login(self, username: str, password: str) -> Dict[str, Any]:
        uname = (username or "").strip()
        if not uname or not password:
            raise AuthenticationError("Username and password are required.")

        now = time.time()
        with self.store.connect(immediate=True) as conn:
            row = conn.execute(
                """
                SELECT u.*, r.name AS role_name
                FROM users u
                JOIN roles r ON u.role_id = r.id
                WHERE u.username = ?
                """,
                (uname,),
            ).fetchone()

            if not row:
                self.store.record_audit_event(
                    None, uname, "Anonymous", "auth", "LOGIN_FAILED", "DENIED", "LOCAL_SIMULATED",
                    details={"reason": "unknown_user"},
                )
                raise AuthenticationError("Invalid username or password.")

            if not row["is_active"]:
                self.store.record_audit_event(
                    row["id"], row["username"], row["role_name"], "auth", "LOGIN_FAILED", "DENIED", "LOCAL_SIMULATED",
                    details={"reason": "inactive_account"},
                )
                raise AuthenticationError("Account is disabled. Contact Platform Administrator.")

            if row["locked_until"] and row["locked_until"] > now:
                raise AuthenticationError("Account temporarily locked due to failed attempts. Retry in 5 minutes.")

            if not verify_password(password, row["password_hash"]):
                fails = int(row["failed_attempts"]) + 1
                locked_until = (now + self.LOCKOUT_SECONDS) if fails >= self.MAX_FAILED_ATTEMPTS else None
                conn.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                    (fails, locked_until, row["id"]),
                )
                self.store.record_audit_event(
                    row["id"], row["username"], row["role_name"], "auth", "LOGIN_FAILED", "DENIED", "LOCAL_SIMULATED",
                    details={"failed_attempts": fails},
                )
                raise AuthenticationError("Invalid username or password.")

            raw_token = secrets.token_urlsafe(32)
            token_hash = self._hash_token(raw_token)
            expires_at = now + self.SESSION_TTL_SECONDS
            now_iso = utc_now_iso()

            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = ? WHERE id = ?",
                (now_iso, row["id"]),
            )
            conn.execute(
                "INSERT INTO user_sessions (id, user_id, token_hash, expires_at, revoked, created_at) VALUES (?, ?, ?, ?, 0, ?)",
                (str(uuid.uuid4()), row["id"], token_hash, expires_at, now_iso),
            )

        self.store.record_audit_event(
            row["id"], row["username"], row["role_name"], "auth", "LOGIN_SUCCESS", "SUCCESS", "LOCAL_SIMULATED",
        )
        return {
            "session_token": raw_token,
            "expires_at": expires_at,
            "username": row["username"],
            "role_name": row["role_name"],
        }

    def logout(self, session_token: str) -> Dict[str, Any]:
        if not session_token:
            return {"logged_out": True}
        token_hash = self._hash_token(session_token)
        actor = None
        try:
            actor = self.resolve_actor(session_token)
        except AuthenticationError:
            pass
        with self.store.connect(immediate=True) as conn:
            conn.execute("UPDATE user_sessions SET revoked = 1 WHERE token_hash = ?", (token_hash,))
        if actor:
            self.store.record_audit_event(
                actor.user_id, actor.username, actor.role_name, "auth", "LOGOUT", "SUCCESS", "LOCAL_SIMULATED"
            )
        return {"logged_out": True}

    def resolve_actor(self, session_token: Optional[str]) -> ActorContext:
        if not session_token:
            raise AuthenticationError("Authentication required.")
        token_hash = self._hash_token(session_token)
        now = time.time()
        with self.store.connect() as conn:
            sess = conn.execute(
                """
                SELECT s.expires_at, s.revoked, u.id, u.username, u.email, u.is_active, u.role_id, r.name AS role_name
                FROM user_sessions s
                JOIN users u ON s.user_id = u.id
                JOIN roles r ON u.role_id = r.id
                WHERE s.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if not sess or sess["revoked"] or sess["expires_at"] <= now or not sess["is_active"]:
                raise AuthenticationError("Session expired or invalid. Please sign in again.")
            perm_rows = conn.execute(
                """
                SELECT p.code
                FROM role_permissions rp
                JOIN permissions p ON rp.permission_id = p.id
                WHERE rp.role_id = ?
                """,
                (sess["role_id"],),
            ).fetchall()
        perms = frozenset(r["code"] for r in perm_rows)
        return ActorContext(
            user_id=sess["id"],
            username=sess["username"],
            email=sess["email"],
            role_name=sess["role_name"],
            permissions=perms,
        )

    def require(self, session_token: Optional[str], permission: str, domain: str = "rbac") -> ActorContext:
        actor = self.resolve_actor(session_token)
        if permission not in actor.permissions:
            self.store.record_audit_event(
                actor.user_id,
                actor.username,
                actor.role_name,
                domain,
                f"ACCESS_DENIED:{permission}",
                "DENIED",
                "LOCAL_SIMULATED",
                details={"required_permission": permission},
            )
            raise AuthorizationError(
                f"Role '{actor.role_name}' lacks permission '{permission}'."
            )
        return actor

    def get_allowed_views(self, session_token: str) -> Dict[str, Any]:
        actor = self.resolve_actor(session_token)
        perms = actor.permissions
        tabs = ["Dashboard"]
        if "terraform:read" in perms:
            tabs.append("Terraform IaC")
        if "k8s:read" in perms:
            tabs.append("Kubernetes & Helm")
        if "vault:status" in perms:
            tabs.append("Vault & Secrets")
        if "monitoring:read" in perms:
            tabs.append("Observability")
        if "topology:read" in perms:
            tabs.extend(["System Design", "Chaos Engineering", "Benchmarks"])
        if "audit:read" in perms:
            tabs.append("Audit Logs")
        if "dashboard:read" in perms:
            tabs.append("Jobs & Execution History")
        if "users:manage" in perms or "config:manage" in perms or actor.role_name == "Security / Vault Operator":
            tabs.append("Settings")

        return {
            "actor_username": actor.username,
            "role_name": actor.role_name,
            "permissions": sorted(perms),
            "allowed_tabs": tabs,
        }


class UserAdminService:
    """Admin-only user provisioning, single-role assignment, and account lifecycle."""

    USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,32}$")
    EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

    def __init__(self, store: CloudForgeStore, auth: AuthService):
        self.store = store
        self.auth = auth

    def list_users_and_roles(self, session_token: str) -> Dict[str, Any]:
        actor = self.auth.resolve_actor(session_token)
        if "users:manage" not in actor.permissions and actor.role_name != "Security / Vault Operator":
            self.auth.require(session_token, "users:manage", domain="users")
        with self.store.connect() as conn:
            users = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT u.id, u.username, u.email, r.name AS role_name, u.is_active, u.created_at, u.last_login_at
                    FROM users u JOIN roles r ON u.role_id = r.id
                    ORDER BY u.username ASC
                    """
                ).fetchall()
            ]
            roles = [dict(r) for r in conn.execute("SELECT id, name, description FROM roles ORDER BY id").fetchall()]
            matrix = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT r.name AS role_name, p.code AS permission, p.domain
                    FROM role_permissions rp
                    JOIN roles r ON rp.role_id = r.id
                    JOIN permissions p ON rp.permission_id = p.id
                    ORDER BY r.id, p.code
                    """
                ).fetchall()
            ]
        return {"users": users, "roles": roles, "role_matrix": matrix}

    def create_or_update_user(
        self, session_token: str, username: str, email: str, password: str, role_name: str
    ) -> Dict[str, Any]:
        actor = self.auth.require(session_token, "users:manage", domain="users")
        uname = (username or "").strip().lower()
        mail = (email or "").strip().lower()
        if not self.USERNAME_RE.match(uname):
            raise ValidationError("Username must be 3-32 chars [a-z0-9._-].")
        if not self.EMAIL_RE.match(mail):
            raise ValidationError("Invalid email address.")
        if not password or len(password) < 12:
            raise ValidationError("Password must be at least 12 characters.")

        with self.store.connect(immediate=True) as conn:
            role_row = conn.execute("SELECT id, name FROM roles WHERE name = ?", (role_name,)).fetchone()
            if not role_row:
                raise ValidationError(f"Unknown role '{role_name}'.")
            existing = conn.execute("SELECT id FROM users WHERE username = ?", (uname,)).fetchone()
            pw_hash = hash_password(password)
            if existing:
                uid = existing["id"]
                conn.execute(
                    "UPDATE users SET email = ?, password_hash = ?, role_id = ?, is_active = 1 WHERE id = ?",
                    (mail, pw_hash, role_row["id"], uid),
                )
                conn.execute("UPDATE user_sessions SET revoked = 1 WHERE user_id = ?", (uid,))
                action = "USER_UPDATED"
            else:
                uid = str(uuid.uuid4())
                conn.execute(
                    "INSERT INTO users (id, username, email, password_hash, role_id, is_active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
                    (uid, uname, mail, pw_hash, role_row["id"], utc_now_iso()),
                )
                action = "USER_CREATED"

        self.store.record_audit_event(
            actor.user_id, actor.username, actor.role_name, "users", action, "SUCCESS", "LOCAL_SIMULATED",
            resource_id=uid, details={"username": uname, "role": role_name},
        )
        return {"user_id": uid, "username": uname, "role_name": role_name, "is_active": True}

    def update_account_status(
        self, session_token: str, target_user_id: str, action: str, new_password: Optional[str] = None
    ) -> Dict[str, Any]:
        actor = self.auth.require(session_token, "users:manage", domain="users")
        if action not in {"deactivate", "activate", "reset_password"}:
            raise ValidationError(f"Unsupported user action '{action}'.")
        if action == "deactivate" and target_user_id == actor.user_id:
            raise ValidationError("Cannot deactivate your own active Administrator account.")

        sessions_revoked = 0
        with self.store.connect(immediate=True) as conn:
            target = conn.execute(
                "SELECT u.*, r.name AS role_name FROM users u JOIN roles r ON u.role_id = r.id WHERE u.id = ?",
                (target_user_id,),
            ).fetchone()
            if not target:
                raise ValidationError("Target user not found.")
            if action == "deactivate":
                if target["role_name"] == "Platform Administrator":
                    active_admins = conn.execute(
                        "SELECT COUNT(*) AS c FROM users u JOIN roles r ON u.role_id = r.id WHERE r.name = 'Platform Administrator' AND u.is_active = 1"
                    ).fetchone()["c"]
                    if active_admins <= 1:
                        raise ValidationError("Cannot deactivate the last active Platform Administrator.")
                conn.execute("UPDATE users SET is_active = 0 WHERE id = ?", (target_user_id,))
                sessions_revoked = conn.execute(
                    "UPDATE user_sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0", (target_user_id,)
                ).rowcount
                is_active = False
            elif action == "activate":
                conn.execute("UPDATE users SET is_active = 1, failed_attempts = 0, locked_until = NULL WHERE id = ?", (target_user_id,))
                is_active = True
            else:
                if not new_password or len(new_password) < 12:
                    raise ValidationError("New password must be at least 12 characters.")
                conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_password), target_user_id))
                sessions_revoked = conn.execute(
                    "UPDATE user_sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0", (target_user_id,)
                ).rowcount
                is_active = bool(target["is_active"])

        self.store.record_audit_event(
            actor.user_id, actor.username, actor.role_name, "users", f"USER_{action.upper()}", "SUCCESS", "LOCAL_SIMULATED",
            resource_id=target_user_id, details={"target_username": target["username"], "sessions_revoked": sessions_revoked},
        )
        return {"target_user_id": target_user_id, "is_active": is_active, "sessions_revoked": sessions_revoked}
