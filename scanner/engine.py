"""Orchestrateur de scan.

Enchaînement de contrôles AVANT d'exécuter le moindre test :
  1. le compte n'est pas suspendu ;
  2. la cible est dans le registre autorisé du client (scope) ;
  3. la cible ne résout pas vers une IP interne/réservée (safety) ;
puis sélection des tests = profil ∩ droits du compte, et exécution module par
module avec limitation de débit et garde santé. Chaque scan est journalisé.
"""
from __future__ import annotations

import importlib
import time

from .catalog import Account, profile_modes, test_mode
from .authorization import AuthorizationStore
from .scope import TargetRegistry, ScopeError
from .safety import RateLimiter, HealthGuard, resolve_and_check, host_from_target, SafetyError
from .http import HttpClient
from .models import ScanResult, Finding, Severity
from .catalog import PROFILES
from .modules.base import REGISTRY, ModuleContext

# importe les modules pour peupler le REGISTRY
for _m in ("builtin_http", "builtin_tls", "builtin_exposure", "builtin_recon",
           "builtin_osint", "builtin_active", "external"):
    importlib.import_module(f".modules.{_m}", package="scanner")


class EngineError(Exception):
    pass


class Engine:
    def __init__(self, registry: TargetRegistry, store: AuthorizationStore | None = None):
        self.registry = registry
        self.store = store or AuthorizationStore()

    def scan(self, account: Account, target: str, profile: str,
             who: str, options: dict | None = None) -> ScanResult:
        options = dict(options or {})
        result = ScanResult(target=target, profile=profile)

        # 1. compte actif ?
        if not account.can_scan():
            raise EngineError(f"Compte suspendu : {account.suspended_reason}")

        # 2. cible autorisée pour ce client ?
        try:
            tgt = self.registry.is_authorized(account.client_id, target)
        except ScopeError as exc:
            raise EngineError(str(exc)) from exc

        # 3. garde-fou IP (jamais une adresse interne, même autorisée par l'admin)
        try:
            resolve_and_check(host_from_target(target), allow_private=False)
        except SafetyError as exc:
            raise EngineError(str(exc)) from exc

        if profile not in PROFILES:
            raise EngineError(f"Profil inconnu : {profile}")

        # 4. sélection des tests : profil ∩ droits du compte
        modes = profile_modes(profile)
        allowed = [t for t in account.entitlements.resolved_tests()
                   if test_mode(t) in modes]

        # profil agressif demandé mais compte sans droit agressif -> déjà filtré
        if "aggressive" in modes and not account.entitlements.allow_aggressive:
            result.errors.append("Profil agressif demandé mais compte sans droit "
                                 "agressif : tests agressifs ignorés.")

        # 5. options du profil
        prof_opts = dict(PROFILES[profile].get("options", {}))
        prof_opts.update(options)
        rate = float(options.get("rate", PROFILES[profile].get("rate", 5)))

        http = HttpClient(rate=RateLimiter(rate), guard=HealthGuard(),
                          verify_tls=options.get("verify_tls", True))
        ctx = ModuleContext(target=target, http=http, options=prof_opts)

        # 6. exécution, un module par classe (dédup via covers)
        ran_classes: set[str] = set()
        self.store.record_scan(target, profile, who)

        for test_id in allowed:
            cls = REGISTRY.get(test_id)
            if cls is None:
                result.modules_skipped[test_id] = "pas de module (couvert ailleurs ou à venir)"
                continue
            if cls.__name__ in ran_classes:
                continue
            ok, why = cls.available()
            if not ok:
                result.modules_skipped[test_id] = why
                continue
            if http.guard.tripped:
                result.modules_skipped[test_id] = "cible en souffrance (garde santé)"
                continue
            ran_classes.add(cls.__name__)
            result.modules_run.append(cls.test_id)
            try:
                for f in cls(ctx).run() or []:
                    result.add(f)
            except Exception as exc:  # un module qui plante n'arrête pas le scan
                result.errors.append(f"{cls.test_id}: {type(exc).__name__}: {exc}")

        result.dedup()
        result.sort()
        result.finished_at = time.time()
        return result
