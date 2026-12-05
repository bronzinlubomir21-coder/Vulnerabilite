"""Registre des cibles, géré par l'admin seul.

Un client ne peut scanner QUE les domaines que l'admin a ajoutés pour lui.
Chaque cible porte la base de son autorisation :
  - "verified"  : propriété prouvée automatiquement (DNS/fichier)
  - "written"   : autorisation écrite assumée par l'admin (contrat, mission)
  - "override"  : l'admin a coché « confiance » et saute la vérif auto —
                  tracé quand même (qui, quand, pourquoi).

Le mode « aucune restriction » d'un compte lève les freins d'INTENSITÉ
(débit, confirmations, types de tests), jamais la règle « cible autorisée » :
on ne peut pas scanner un domaine absent du registre, ni une IP interne.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict

from .safety import host_from_target, resolve_and_check, SafetyError


class ScopeError(Exception):
    pass


@dataclass
class Target:
    host: str
    client_id: str
    basis: str              # "verified" | "written" | "override"
    added_by: str           # identifiant de l'admin
    added_at: float = field(default_factory=time.time)
    reference: str = ""     # contrat/mission pour "written", justif pour "override"

    def to_dict(self) -> dict:
        return asdict(self)


class TargetRegistry:
    """Liste des cibles autorisées par client. Seules les méthodes admin_*
    ajoutent/retirent ; le moteur n'appelle que is_authorized()."""

    def __init__(self):
        self._targets: dict[str, list[Target]] = {}  # client_id -> [Target]

    # --- Opérations réservées à l'admin ------------------------------------
    def admin_add_verified(self, client_id: str, target: str, added_by: str) -> Target:
        """Ajoute une cible après preuve de propriété (DNS/fichier déjà validée)."""
        host = self._safe_host(target)
        t = Target(host=host, client_id=client_id, basis="verified", added_by=added_by)
        self._targets.setdefault(client_id, []).append(t)
        return t

    def admin_add_written(self, client_id: str, target: str, added_by: str,
                          reference: str) -> Target:
        """Ajoute une cible sur autorisation écrite (contrat/mission)."""
        if not reference.strip():
            raise ScopeError("Une référence écrite est exigée (contrat, ordre de mission).")
        host = self._safe_host(target)
        t = Target(host=host, client_id=client_id, basis="written",
                   added_by=added_by, reference=reference.strip())
        self._targets.setdefault(client_id, []).append(t)
        return t

    def admin_add_override(self, client_id: str, target: str, added_by: str,
                           justification: str) -> Target:
        """Bouton « confiance » : saute la vérif auto, mais trace l'override.

        Exige une justification : c'est elle qui engage l'admin et protège
        l'exploitant. Ne contourne jamais le filtre IP interne/réservée.
        """
        if not justification.strip():
            raise ScopeError(
                "Le mode « confiance » exige une justification écrite : c'est la "
                "trace qui atteste que l'admin assume l'autorisation de la cible."
            )
        host = self._safe_host(target)
        t = Target(host=host, client_id=client_id, basis="override",
                   added_by=added_by, reference=justification.strip())
        self._targets.setdefault(client_id, []).append(t)
        return t

    def admin_remove(self, client_id: str, host: str) -> bool:
        lst = self._targets.get(client_id, [])
        before = len(lst)
        self._targets[client_id] = [t for t in lst if t.host != host.lower()]
        return len(self._targets[client_id]) < before

    def list_for(self, client_id: str) -> list[Target]:
        return list(self._targets.get(client_id, []))

    # --- Consultée par le moteur -------------------------------------------
    def is_authorized(self, client_id: str, target: str) -> Target:
        """Lève si la cible n'est pas dans le registre du client."""
        try:
            host = host_from_target(target)
        except SafetyError as exc:
            raise ScopeError(str(exc)) from exc
        for t in self._targets.get(client_id, []):
            if t.host == host.lower():
                return t
        raise ScopeError(
            f"{host} n'est pas dans la liste autorisée du client {client_id}. "
            "Seul l'admin peut l'y ajouter."
        )

    # --- Interne ------------------------------------------------------------
    @staticmethod
    def _safe_host(target: str) -> str:
        host = host_from_target(target)
        # Même en mode admin, jamais une IP interne/réservée : garde-fou dur.
        resolve_and_check(host, allow_private=False)
        return host.lower()
