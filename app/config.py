"""Configuration via variables d'environnement.

En local : SQLite, aucun service requis.
En production : définir DATABASE_URL (PostgreSQL) et SECRET_KEY.
"""
from __future__ import annotations

import os
from functools import lru_cache


class Settings:
    def __init__(self) -> None:
        self.app_name = os.getenv("APP_NAME", "GangScan")
        self.secret_key = os.getenv("SECRET_KEY", "dev-insecure-change-me")
        self.database_url = os.getenv("DATABASE_URL", "sqlite:///./vulnscan.db")
        self.token_hours = int(os.getenv("TOKEN_HOURS", "12"))
        self.ownership_secret = os.getenv("OWNERSHIP_SECRET", "change-this-ownership-secret")
        # admin initial créé au démarrage s'il n'existe aucun admin
        self.admin_email = os.getenv("ADMIN_EMAIL", "")
        self.admin_password = os.getenv("ADMIN_PASSWORD", "")
        self.cookie_secure = os.getenv("COOKIE_SECURE", "0") == "1"
        # exécution des scans : thread (simple) ; 'rq' possible plus tard
        self.max_concurrent_scans = int(os.getenv("MAX_CONCURRENT_SCANS", "2"))


@lru_cache
def get_settings() -> Settings:
    return Settings()
