"""Connexion base de données (SQLAlchemy)."""
from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from .config import get_settings

settings = get_settings()

_connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=_connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    from . import models_db  # noqa: F401  (enregistre les tables)
    import time
    from sqlalchemy.exc import OperationalError, IntegrityError, ProgrammingError

    last_err: Exception | None = None
    for _ in range(30):
        try:
            Base.metadata.create_all(bind=engine)
            return
        except (IntegrityError, ProgrammingError):
            # Tables déjà créées en parallèle par un autre worker : OK.
            return
        except OperationalError as exc:  # base pas encore prête
            last_err = exc
            time.sleep(2)
    if last_err is not None:
        raise last_err
