"""Garde-fous réseau : empêche de viser des cibles interdites et de taper trop fort.

- Résolution DNS puis refus des IP privées / loopback / lien-local / réservées,
  pour bloquer le SSRF et les erreurs de cible (jamais une adresse interne).
- Limiteur de débit simple et pause automatique si la cible faiblit.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
import time
from urllib.parse import urlparse


class SafetyError(Exception):
    pass


# Plages IP qu'on refuse de scanner (interne, réservé). Protège contre le SSRF
# et contre viser par erreur une cible non autorisée.
def _is_blocked_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def resolve_and_check(host: str, allow_private: bool = False) -> list[str]:
    """Résout l'hôte et renvoie ses IP, en refusant les plages interdites.

    allow_private=True est réservé aux tests en labo (localhost volontaire).
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise SafetyError(f"DNS impossible pour {host!r} : {exc}") from exc

    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise SafetyError(f"Aucune IP pour {host!r}")

    if not allow_private:
        for ip in ips:
            if _is_blocked_ip(ip):
                raise SafetyError(
                    f"{host} pointe vers une adresse interne/réservée ({ip}). "
                    "Scan refusé (protection SSRF / cible interdite)."
                )
    return ips


def host_from_target(target: str) -> str:
    parsed = urlparse(target if "://" in target else f"//{target}", scheme="http")
    host = parsed.hostname
    if not host:
        raise SafetyError(f"Cible illisible : {target!r}")
    return host


class RateLimiter:
    """Limiteur de débit à jeton simple, partagé entre threads."""

    def __init__(self, max_per_sec: float):
        self.min_interval = 1.0 / max_per_sec if max_per_sec > 0 else 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            if now < self._next:
                time.sleep(self._next - now)
                now = time.monotonic()
            self._next = now + self.min_interval


class HealthGuard:
    """Met le scan en pause si la cible renvoie trop d'erreurs/timeouts d'affilée."""

    def __init__(self, max_consecutive_errors: int = 8):
        self.max = max_consecutive_errors
        self._errors = 0
        self._lock = threading.Lock()
        self.tripped = False

    def ok(self) -> None:
        with self._lock:
            self._errors = 0

    def error(self) -> bool:
        """Retourne True s'il faut s'arrêter (cible en souffrance)."""
        with self._lock:
            self._errors += 1
            if self._errors >= self.max:
                self.tripped = True
            return self.tripped
