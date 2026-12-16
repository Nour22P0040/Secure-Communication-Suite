"""State shared by the GUI pages that need a logged-in user."""

from __future__ import annotations

import os
from typing import Callable, Optional, Union

from authentication import AuthManager, Session
from database import DEFAULT_DB_PATH, Database
from key_management import KeyManager

Listener = Callable[[Optional[Session]], None]


class AppContext:
    def __init__(self, db_path: Union[str, os.PathLike] = DEFAULT_DB_PATH, auth: Optional[AuthManager] = None) -> None:
        self.auth = auth or AuthManager(Database(db_path))
        self.db = self.auth.db
        self.kms = KeyManager(self.auth)
        self.session: Optional[Session] = None
        self._listeners: list[Listener] = []

    def subscribe(self, listener: Listener) -> None:
        self._listeners.append(listener)

    def set_session(self, session: Optional[Session]) -> None:
        self.session = session
        for listener in list(self._listeners):
            listener(session)

    def logged_in(self) -> bool:
        return self.session is not None and self.auth.is_authenticated(self.session)

    def logout(self) -> None:
        if self.session is not None:
            self.auth.logout_user(self.session)
        self.set_session(None)

    def username_of(self, user_id: str) -> str:
        try:
            return self.auth.get_user(user_id=user_id).username
        except LookupError:
            return user_id[:8]
