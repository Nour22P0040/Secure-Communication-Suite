"""In-memory session management (Authentication module)."""

from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Optional

from Crypto.PublicKey.RSA import RsaKey

from authentication.errors import NotAuthenticatedError
from database.database import utc_now

__all__ = ["Session", "SessionManager", "DEFAULT_IDLE_TIMEOUT", "DEFAULT_MAX_LIFETIME"]

DEFAULT_IDLE_TIMEOUT = timedelta(minutes=30)
DEFAULT_MAX_LIFETIME = timedelta(hours=8)
Clock = Callable[[], datetime]


@dataclass(eq=False)
class Session:
    """An authenticated session."""

    token: str = field(repr=False)
    user_id: str
    username: str
    role: str
    created_at: datetime
    last_seen: datetime
    expires_at: datetime
    private_key: Optional[RsaKey] = field(default=None, repr=False)
    active: bool = True


class SessionManager:
    """Registry of live sessions."""

    def __init__(self, idle_timeout: timedelta = DEFAULT_IDLE_TIMEOUT,
                 max_lifetime: timedelta = DEFAULT_MAX_LIFETIME, clock: Clock = utc_now) -> None:
        self.idle_timeout = idle_timeout
        self.max_lifetime = max_lifetime
        self.clock = clock
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def create(self, user_id: str, username: str, role: str, private_key: RsaKey) -> Session:
        now = self.clock()
        session = Session(token=secrets.token_urlsafe(32), user_id=user_id, username=username, role=role,
                          created_at=now, last_seen=now, expires_at=now + self.max_lifetime,
                          private_key=private_key)
        with self._lock:
            self._sessions[session.token] = session
        return session

    def validate(self, session: object) -> Session:
        """Return the session if it is live, else raise NotAuthenticatedError."""
        if not isinstance(session, Session):
            raise NotAuthenticatedError()
        with self._lock:
            registered = self._sessions.get(session.token)
            if registered is not session or not session.active:
                raise NotAuthenticatedError()
            now = self.clock()
            if now >= session.expires_at or now - session.last_seen >= self.idle_timeout:
                self._terminate_locked(session)
                raise NotAuthenticatedError("Session expired: please log in again")
            session.last_seen = now
            return session

    def is_valid(self, session: object) -> bool:
        try:
            self.validate(session)
            return True
        except NotAuthenticatedError:
            return False

    def terminate(self, session: object) -> bool:
        """End a session and clear its sensitive data."""
        if not isinstance(session, Session):
            return False
        with self._lock:
            live = self._sessions.get(session.token) is session and session.active
            self._terminate_locked(session)
            return live

    def active_count(self) -> int:
        with self._lock:
            return len(self._sessions)

    def _terminate_locked(self, session: Session) -> None:
        if self._sessions.get(session.token) is session:
            del self._sessions[session.token]
        session.active = False
        session.private_key = None
        session.token = ""
