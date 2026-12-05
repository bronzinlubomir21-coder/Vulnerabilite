"""Pont entre l'application web et le moteur de scan.

Construit un Account et un TargetRegistry à partir de la base, lance le moteur
en arrière-plan (ThreadPool) et enregistre le résultat dans la table Scan.
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .config import get_settings
from .db import SessionLocal
from .models_db import User, Scan, Target, Screening

from scanner.catalog import Account, Entitlements
from scanner.scope import TargetRegistry
from scanner.engine import Engine, EngineError
from scanner.sanctions import screen_person

settings = get_settings()
_executor = ThreadPoolExecutor(max_workers=settings.max_concurrent_scans)
_lock = threading.Lock()


def entitlements_from_user(user: User) -> Entitlements:
    data = user.entitlements or {}
    if not data:
        return Entitlements.from_plan(user.plan or "gratuit")
    return Entitlements(
        categories=set(data.get("categories", [])),
        tests=set(data.get("tests", [])),
        allow_aggressive=bool(data.get("allow_aggressive", False)),
        max_targets=int(data.get("max_targets", 1)),
        max_concurrency=int(data.get("max_concurrency", 1)),
    )


def entitlements_to_dict(e: Entitlements) -> dict:
    return {
        "categories": sorted(e.categories),
        "tests": sorted(e.tests),
        "allow_aggressive": e.allow_aggressive,
        "max_targets": e.max_targets,
        "max_concurrency": e.max_concurrency,
    }


def account_from_user(user: User) -> Account:
    acc = Account.create(str(user.id), user.plan or "gratuit")
    acc.entitlements = entitlements_from_user(user)
    if user.suspended:
        acc.suspended = True
        acc.suspended_reason = user.suspended_reason or ""
    return acc


def registry_from_user(user: User, db) -> TargetRegistry:
    reg = TargetRegistry()
    for t in db.query(Target).filter(Target.client_id == user.id).all():
        # réinjecte sans refaire la vérif réseau (déjà faite à l'ajout par l'admin)
        from scanner.scope import Target as EngTarget
        reg._targets.setdefault(str(user.id), []).append(
            EngTarget(host=t.host, client_id=str(user.id), basis=t.basis,
                      added_by=t.added_by, reference=t.reference))
    return reg


def _run_scan(scan_id: int) -> None:
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        user = db.get(User, scan.client_id)
        scan.status = "running"
        db.commit()

        account = account_from_user(user)
        if getattr(scan, "by_admin", False):
            # Scan lancé par l'admin à la place du client : tous les tests,
            # compte non bloqué. La cible reste limitée aux domaines autorisés
            # du client (registre ci-dessous) : la barrière légale est conservée.
            account.entitlements = Entitlements.unrestricted()
            account.suspended = False
        registry = registry_from_user(user, db)
        engine = Engine(registry)
        who = scan.initiator or user.email
        try:
            result = engine.scan(account, scan.target, scan.profile, who=who)
            scan.result = result.to_dict()
            scan.grade = result.grade()
            scan.status = "done"
            scan.finished_at = result.finished_at
        except EngineError as exc:
            scan.status = "error"
            scan.error = str(exc)
        except Exception as exc:  # garde-fou
            scan.status = "error"
            scan.error = f"{type(exc).__name__}: {exc}"
        db.commit()
    finally:
        db.close()


def enqueue_scan(scan_id: int) -> None:
    _executor.submit(_run_scan, scan_id)


def _run_screening(screening_id: int) -> None:
    """Crible une personne contre les listes publiques (OFAC + ONU)."""
    db = SessionLocal()
    try:
        sc = db.get(Screening, screening_id)
        if sc is None:
            return
        sc.status = "running"
        db.commit()
        try:
            sc.result = screen_person(sc.subject_nom, sc.subject_prenom,
                                      sc.subject_dob or "", sc.subject_country or "")
            sc.status = "done"
            sc.finished_at = time.time()
        except Exception as exc:  # garde-fou (réseau indisponible, etc.)
            sc.status = "error"
            sc.error = f"{type(exc).__name__}: {exc}"
        db.commit()
    finally:
        db.close()


def enqueue_screening(screening_id: int) -> None:
    _executor.submit(_run_screening, screening_id)
