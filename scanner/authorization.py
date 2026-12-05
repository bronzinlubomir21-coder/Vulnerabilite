"""Barrière d'autorisation — le cœur légal de l'outil.

AUCUN scan ne démarre tant que la cible n'est pas autorisée. Une cible est
autorisée de deux façons :

  1. Preuve de propriété du domaine :
       - enregistrement DNS TXT  vulnscan-verify=<jeton>
       - ou fichier  /.well-known/vulnscan-verify.txt  contenant <jeton>
  2. Autorisation manuelle consignée (cible + qui + quand + référence écrite),
     pour les engagements de pentest sous contrat.

Chaque autorisation et chaque scan sont écrits dans un journal horodaté.
"""
from __future__ import annotations

import json
import os
import socket
import time
import urllib.request
from dataclasses import dataclass, asdict

from .safety import host_from_target


class AuthorizationError(Exception):
    pass


@dataclass
class Grant:
    target: str
    method: str          # "dns" | "file" | "manual"
    who: str             # qui a autorisé / lancé
    when: float
    reference: str = ""  # n° de contrat, ticket, etc. pour le mode manuel

    def to_dict(self) -> dict:
        return asdict(self)


class AuthorizationStore:
    """Journal des autorisations et des scans (fichier JSONL)."""

    def __init__(self, path: str | None = None):
        self.path = path or os.path.join(
            os.path.expanduser("~"), ".vulnscan", "authorizations.jsonl"
        )
        os.makedirs(os.path.dirname(self.path), exist_ok=True)

    def _append(self, record: dict) -> None:
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def record_grant(self, grant: Grant) -> None:
        self._append({"type": "grant", **grant.to_dict()})

    def record_scan(self, target: str, profile: str, who: str) -> None:
        self._append({
            "type": "scan", "target": target, "profile": profile,
            "who": who, "when": time.time(),
        })


def _expected_token(target: str, secret: str) -> str:
    """Jeton déterministe à poser par le client pour prouver la propriété."""
    import hashlib
    host = host_from_target(target)
    return "vulnscan-" + hashlib.sha256(f"{host}:{secret}".encode()).hexdigest()[:24]


def issue_token(target: str, secret: str) -> dict:
    """Donne au client les instructions de vérification à afficher sur le site."""
    host = host_from_target(target)
    token = _expected_token(target, secret)
    return {
        "host": host,
        "token": token,
        "dns": f'Ajoutez un enregistrement TXT sur {host} : "vulnscan-verify={token}"',
        "file": (
            f"Ou déposez le fichier https://{host}/.well-known/vulnscan-verify.txt "
            f"contenant exactement : {token}"
        ),
    }


def _check_dns(host: str, token: str) -> bool:
    try:
        import dns.resolver  # type: ignore
        answers = dns.resolver.resolve(host, "TXT")
        for r in answers:
            if f"vulnscan-verify={token}" in r.to_text().strip('"'):
                return True
    except ImportError:
        # dnspython absent : on tente un repli très limité, sinon on renonce au DNS
        return False
    except Exception:
        return False
    return False


def _check_file(host: str, token: str, timeout: int = 10) -> bool:
    url = f"https://{host}/.well-known/vulnscan-verify.txt"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "VulnScan-Verify"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            body = resp.read(4096).decode("utf-8", "replace")
        return token in body
    except Exception:
        return False


def verify_ownership(target: str, secret: str, who: str,
                     store: AuthorizationStore | None = None) -> Grant:
    """Vérifie la propriété (DNS ou fichier). Lève si aucune preuve trouvée."""
    host = host_from_target(target)
    token = _expected_token(target, secret)
    method = None
    if _check_dns(host, token):
        method = "dns"
    elif _check_file(host, token):
        method = "file"
    if method is None:
        raise AuthorizationError(
            f"Propriété de {host} non prouvée. Posez le jeton DNS ou le fichier "
            "de vérification (voir issue_token) puis réessayez."
        )
    grant = Grant(target=target, method=method, who=who, when=time.time())
    if store:
        store.record_grant(grant)
    return grant


def grant_manual(target: str, who: str, reference: str,
                 store: AuthorizationStore | None = None) -> Grant:
    """Autorisation manuelle sous contrat — exige une référence écrite."""
    if not reference.strip():
        raise AuthorizationError(
            "Le mode manuel exige une référence écrite (contrat, ordre de mission, "
            "ticket) attestant l'autorisation du propriétaire de la cible."
        )
    grant = Grant(target=target, method="manual", who=who,
                  when=time.time(), reference=reference.strip())
    if store:
        store.record_grant(grant)
    return grant
