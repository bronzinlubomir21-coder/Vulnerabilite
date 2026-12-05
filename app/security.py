"""Sécurité : hachage des mots de passe, JWT en cookie, dépendances d'accès."""
from __future__ import annotations

import time

import jwt
from fastapi import Depends, HTTPException, Request, status
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models_db import User

settings = get_settings()
_pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")
ALGO = "HS256"
COOKIE = "vs_session"


def hash_password(pw: str) -> str:
    return _pwd.hash(pw)


def verify_password(pw: str, h: str) -> bool:
    try:
        return _pwd.verify(pw, h)
    except Exception:
        return False


def make_token(user: User) -> str:
    now = int(time.time())
    payload = {"sub": str(user.id), "role": user.role,
               "iat": now, "exp": now + settings.token_hours * 3600}
    return jwt.encode(payload, settings.secret_key, algorithm=ALGO)


def _decode(token: str) -> dict | None:
    try:
        return jwt.decode(token, settings.secret_key, algorithms=[ALGO])
    except Exception:
        return None


def current_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    data = _decode(token)
    if not data:
        return None
    user = db.get(User, int(data["sub"]))
    return user


def require_user(user: User | None = Depends(current_user)) -> User:
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Connexion requise",
                            headers={"Location": "/login"})
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Accès administrateur requis")
    return user
