"""Base des modules de test et registre.

Chaque test est une sous-classe de Module enregistrée via @register. Le moteur
consulte le registre, filtre selon les droits du compte et le profil, puis
exécute. Ajouter un test = ajouter une classe : c'est ainsi qu'on empile
« le plus de tests possible ».
"""
from __future__ import annotations

import shutil
from typing import Iterable

from ..http import HttpClient
from ..models import Finding, Severity


REGISTRY: dict[str, type["Module"]] = {}


def register(cls: type["Module"]) -> type["Module"]:
    if not cls.test_id:
        raise ValueError(f"{cls.__name__} sans test_id")
    # un module peut satisfaire plusieurs tests du catalogue (ex. Wapiti)
    for tid in {cls.test_id, *getattr(cls, "covers", [])}:
        REGISTRY[tid] = cls
    return cls


class ModuleContext:
    """Tout ce dont un module a besoin pour s'exécuter."""
    def __init__(self, target: str, http: HttpClient, options: dict | None = None):
        self.target = target.rstrip("/")
        self.http = http
        self.options = options or {}


class Module:
    test_id: str = ""              # doit correspondre au catalogue
    covers: list[str] = []         # autres tests du catalogue que ce module couvre
    requires_binary: str | None = None   # outil externe requis, ex. "nmap"

    def __init__(self, ctx: ModuleContext):
        self.ctx = ctx

    @classmethod
    def available(cls) -> tuple[bool, str]:
        """(disponible ?, raison si non). Vérifie la présence de l'outil externe."""
        if cls.requires_binary and shutil.which(cls.requires_binary) is None:
            return False, f"outil '{cls.requires_binary}' non installé"
        return True, ""

    def run(self) -> Iterable[Finding]:  # pragma: no cover - interface
        raise NotImplementedError

    # Aides pour fabriquer un Finding rapidement
    def finding(self, title: str, severity: Severity, **kw) -> Finding:
        return Finding(title=title, severity=severity, tool=self.test_id,
                       target=self.ctx.target, **kw)
