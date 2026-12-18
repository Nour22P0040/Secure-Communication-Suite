"""Authentication module: registration, login, logout and sessions."""

from authentication.auth import (
    AuthManager,
    get_auth_manager,
    get_current_user,
    is_authenticated,
    login_user,
    logout_user,
    register_user,
    set_auth_manager,
    verify_password,
)
from authentication.errors import (
    AccountLockedError,
    AuthError,
    InvalidCredentialsError,
    NotAuthenticatedError,
    PrivateKeyDecryptionError,
    UserNotFoundError,
    UsernameTakenError,
    ValidationError,
)
from authentication.password_manager import Argon2Params
from authentication.session_manager import Session, SessionManager

__all__ = [
    "AuthManager", "Session", "SessionManager", "Argon2Params",
    "register_user", "login_user", "logout_user", "verify_password", "is_authenticated", "get_current_user",
    "get_auth_manager", "set_auth_manager",
    "AuthError", "AccountLockedError", "ValidationError", "UsernameTakenError", "InvalidCredentialsError",
    "PrivateKeyDecryptionError", "NotAuthenticatedError", "UserNotFoundError",
]
