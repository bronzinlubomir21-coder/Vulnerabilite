"""Application web VulnScan : vitrine, authentification, espace client, espace admin."""
from __future__ import annotations

import json
import os
import time

from fastapi import FastAPI, Depends, Form, HTTPException, Request, status
from fastapi.responses import (HTMLResponse, RedirectResponse, FileResponse,
                               JSONResponse, Response)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db, init_db, SessionLocal
from .models_db import User, Target, Scan, AuditLog, ConsentRecord, Screening
from .security import (hash_password, verify_password, make_token, COOKIE,
                       current_user, require_user, require_admin)
from .scanning import (enqueue_scan, enqueue_screening, entitlements_from_user,
                       entitlements_to_dict, account_from_user)

from scanner.catalog import (TEST_CATALOG, PLANS, PROFILES, Entitlements,
                             profile_modes, test_mode, all_categories)
from scanner.scope import ScopeError
from scanner.safety import resolve_and_check, host_from_target, SafetyError

settings = get_settings()
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
app = FastAPI(title=settings.app_name)
templates = Jinja2Templates(directory=os.path.join(BASE, "app", "templates"))

app.mount("/static", StaticFiles(directory=os.path.join(BASE, "app", "static")), name="static")
SITE_DIR = os.path.join(BASE, "site")


def audit(db: Session, actor: str, action: str, detail: str = "") -> None:
    db.add(AuditLog(actor=actor, action=action, detail=detail, at=time.time()))
    db.commit()


@app.on_event("startup")
def _startup() -> None:
    init_db()
    # crée un admin initial si aucun n'existe et si les variables sont fournies
    if settings.admin_email and settings.admin_password:
        db = SessionLocal()
        try:
            if not db.query(User).filter(User.role == "admin").first():
                admin = User(email=settings.admin_email.lower(),
                             password_hash=hash_password(settings.admin_password),
                             role="admin", plan="agence",
                             entitlements=entitlements_to_dict(Entitlements.unrestricted()),
                             verification_status="verified")
                db.add(admin)
                db.commit()
        finally:
            db.close()


# --------------------------------------------------------------------------- #
# Pages publiques (vitrine + légal servis depuis site/)
# --------------------------------------------------------------------------- #
@app.get("/", response_class=HTMLResponse)
def home(user: User | None = Depends(current_user)):
    path = os.path.join(SITE_DIR, "index.html")
    if os.path.exists(path):
        return FileResponse(path)
    return HTMLResponse("<h1>GangScan</h1>")


@app.get("/{page}.html", response_class=HTMLResponse)
def legal(page: str):
    if page not in ("mentions-legales", "cgu", "confidentialite", "_legal"):
        raise HTTPException(404)
    path = os.path.join(SITE_DIR, f"{page}.html")
    if not os.path.exists(path):
        raise HTTPException(404)
    return FileResponse(path)


@app.get("/_legal.css")
def legal_css():
    return FileResponse(os.path.join(SITE_DIR, "_legal.css"))


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


# --------------------------------------------------------------------------- #
# Authentification
# --------------------------------------------------------------------------- #
@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request, error: str = ""):
    return templates.TemplateResponse(request, "login.html", {"request": request, "error": error,
                                                      "app_name": settings.app_name})


@app.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...),
          db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == email.lower().strip()).first()
    if not user or not verify_password(password, user.password_hash):
        return RedirectResponse("/login?error=Identifiants+invalides", status_code=303)
    resp = RedirectResponse("/admin" if user.role == "admin" else "/dashboard",
                            status_code=303)
    resp.set_cookie(COOKIE, make_token(user), httponly=True, samesite="lax",
                    secure=settings.cookie_secure, max_age=settings.token_hours * 3600)
    return resp


@app.get("/register", response_class=HTMLResponse)
def register_form(request: Request, error: str = ""):
    return templates.TemplateResponse(request, "register.html", {"request": request, "error": error,
                                                         "app_name": settings.app_name})


@app.post("/register")
def register(email: str = Form(...), password: str = Form(...),
             company: str = Form(""), db: Session = Depends(get_db)):
    email = email.lower().strip()
    if db.query(User).filter(User.email == email).first():
        return RedirectResponse("/register?error=Email+déjà+utilisé", status_code=303)
    if len(password) < 8:
        return RedirectResponse("/register?error=Mot+de+passe+trop+court", status_code=303)
    user = User(email=email, password_hash=hash_password(password), company=company,
                role="client", plan="gratuit",
                entitlements=entitlements_to_dict(Entitlements.from_plan("gratuit")),
                verification_status="pending")
    db.add(user)
    db.commit()
    audit(db, email, "register", f"nouveau client {email}")
    resp = RedirectResponse("/dashboard", status_code=303)
    resp.set_cookie(COOKIE, make_token(user), httponly=True, samesite="lax",
                    secure=settings.cookie_secure, max_age=settings.token_hours * 3600)
    return resp


@app.get("/logout")
def logout():
    resp = RedirectResponse("/", status_code=303)
    resp.delete_cookie(COOKIE)
    return resp


# --------------------------------------------------------------------------- #
# Espace client
# --------------------------------------------------------------------------- #
def _allowed_profiles(user: User) -> list[str]:
    ent = entitlements_from_user(user)
    out = []
    for name in PROFILES:
        modes = profile_modes(name)
        if "aggressive" in modes and not ent.allow_aggressive:
            continue
        out.append(name)
    return out


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, user: User = Depends(require_user),
              db: Session = Depends(get_db)):
    if user.role == "admin":
        return RedirectResponse("/admin", status_code=303)
    targets = db.query(Target).filter(Target.client_id == user.id).all()
    scans = db.query(Scan).filter(Scan.client_id == user.id)\
              .order_by(Scan.created_at.desc()).limit(50).all()
    return templates.TemplateResponse(request, "dashboard.html", {
        "request": request, "user": user, "targets": targets, "scans": scans,
        "profiles": _allowed_profiles(user), "app_name": settings.app_name,
    })


@app.post("/scan")
def launch_scan(user: User = Depends(require_user), target: str = Form(...),
                profile: str = Form("rapide"), db: Session = Depends(get_db)):
    if user.suspended:
        raise HTTPException(403, "Compte suspendu")
    # la cible doit appartenir au client (ajoutée par l'admin)
    t = db.query(Target).filter(Target.client_id == user.id,
                                Target.host == target.lower()).first()
    if not t:
        raise HTTPException(403, "Cible non autorisée pour ce compte")
    if profile not in _allowed_profiles(user):
        raise HTTPException(403, "Profil non autorisé pour ce forfait")
    scan = Scan(client_id=user.id, target=f"https://{t.host}", profile=profile,
                status="queued", initiator=user.email)
    db.add(scan)
    db.commit()
    audit(db, user.email, "scan", f"{t.host} profil={profile}")
    enqueue_scan(scan.id)
    return RedirectResponse(f"/scan/{scan.id}", status_code=303)


@app.get("/scan/{scan_id}", response_class=HTMLResponse)
def scan_detail(scan_id: int, request: Request, user: User = Depends(require_user),
                db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan or (scan.client_id != user.id and user.role != "admin"):
        raise HTTPException(404)
    return templates.TemplateResponse(request, "scan_detail.html", {
        "request": request, "user": user, "scan": scan, "app_name": settings.app_name,
    })


@app.get("/scan/{scan_id}/status")
def scan_status(scan_id: int, user: User = Depends(require_user),
                db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan or (scan.client_id != user.id and user.role != "admin"):
        raise HTTPException(404)
    return {"status": scan.status, "grade": scan.grade,
            "counts": (scan.result or {}).get("counts", {})}


# --------------------------------------------------------------------------- #
# Espace admin
# --------------------------------------------------------------------------- #
@app.get("/admin", response_class=HTMLResponse)
def admin_home(request: Request, admin: User = Depends(require_admin),
               db: Session = Depends(get_db)):
    clients = db.query(User).filter(User.role == "client")\
                .order_by(User.created_at.desc()).all()
    my_targets = db.query(Target).filter(Target.client_id == admin.id).all()
    my_scans = db.query(Scan).filter(Scan.client_id == admin.id)\
                 .order_by(Scan.created_at.desc()).limit(10).all()
    return templates.TemplateResponse(request, "admin_clients.html", {
        "request": request, "admin": admin, "clients": clients,
        "my_targets": my_targets, "my_scans": my_scans, "profiles": PROFILES,
        "plans": PLANS, "app_name": settings.app_name,
    })


# --- Espace de test personnel de l'admin (ses propres domaines autorisés) ---
@app.post("/admin/me/targets")
async def admin_self_add_target(request: Request, admin: User = Depends(require_admin),
                                db: Session = Depends(get_db)):
    form = await request.form()
    raw = (form.get("host") or "").strip()
    basis = form.get("basis", "verified")
    reference = (form.get("reference") or "").strip()
    try:
        host = host_from_target(raw)
        resolve_and_check(host, allow_private=False)   # jamais une IP interne
    except SafetyError as exc:
        raise HTTPException(400, str(exc))
    if basis in ("written", "override") and not reference:
        raise HTTPException(400, "Une référence/justification écrite est exigée.")
    t = Target(host=host.lower(), client_id=admin.id, basis=basis,
               reference=reference, added_by=admin.email)
    db.add(t)
    db.commit()
    audit(db, admin.email, "self_add_target", f"{host} (perso, {basis})")
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/me/targets/{target_id}/delete")
def admin_self_del_target(target_id: int, admin: User = Depends(require_admin),
                          db: Session = Depends(get_db)):
    t = db.get(Target, target_id)
    if t and t.client_id == admin.id:
        db.delete(t)
        db.commit()
        audit(db, admin.email, "self_del_target", f"{t.host}")
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/me/scan")
def admin_self_scan(admin: User = Depends(require_admin), target: str = Form(...),
                    profile: str = Form("complet"), db: Session = Depends(get_db)):
    """L'admin lance un scan sur SON PROPRE domaine autorisé, tous tests."""
    t = db.query(Target).filter(Target.client_id == admin.id,
                                Target.host == target.lower().strip()).first()
    if not t:
        raise HTTPException(403, "Cible non autorisée (ajoutez-la d'abord à votre espace perso)")
    if profile not in PROFILES:
        profile = "complet"
    scan = Scan(client_id=admin.id, target=f"https://{t.host}", profile=profile,
                status="queued", by_admin=True, initiator=admin.email)
    db.add(scan)
    db.commit()
    audit(db, admin.email, "self_scan", f"{t.host} profil={profile} (perso, tous tests)")
    enqueue_scan(scan.id)
    return RedirectResponse(f"/scan/{scan.id}", status_code=303)


@app.post("/admin/clients")
def admin_create_client(admin: User = Depends(require_admin), email: str = Form(...),
                        password: str = Form(...), plan: str = Form("gratuit"),
                        company: str = Form(""), db: Session = Depends(get_db)):
    email = email.lower().strip()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(400, "Email déjà utilisé")
    plan = plan if plan in PLANS else "gratuit"
    user = User(email=email, password_hash=hash_password(password), company=company,
                role="client", plan=plan,
                entitlements=entitlements_to_dict(Entitlements.from_plan(plan)),
                verification_status="pending")
    db.add(user)
    db.commit()
    audit(db, admin.email, "create_client", f"{email} plan={plan}")
    return RedirectResponse(f"/admin/clients/{user.id}", status_code=303)


@app.get("/admin/clients/{client_id}", response_class=HTMLResponse)
def admin_client(client_id: int, request: Request, admin: User = Depends(require_admin),
                 db: Session = Depends(get_db)):
    client = db.get(User, client_id)
    if not client or client.role != "client":
        raise HTTPException(404)
    ent = entitlements_from_user(client)
    targets = db.query(Target).filter(Target.client_id == client.id).all()
    scans = db.query(Scan).filter(Scan.client_id == client.id)\
              .order_by(Scan.created_at.desc()).limit(20).all()
    screenings = db.query(Screening).filter(Screening.client_id == client.id)\
                   .order_by(Screening.created_at.desc()).limit(20).all()
    return templates.TemplateResponse(request, "admin_client.html", {
        "request": request, "admin": admin, "client": client, "ent": ent,
        "targets": targets, "scans": scans, "screenings": screenings,
        "catalog": TEST_CATALOG, "profiles": PROFILES, "app_name": settings.app_name,
    })


@app.post("/admin/clients/{client_id}/rights")
async def admin_rights(client_id: int, request: Request,
                       admin: User = Depends(require_admin),
                       db: Session = Depends(get_db)):
    client = db.get(User, client_id)
    if not client:
        raise HTTPException(404)
    form = await request.form()
    categories = form.getlist("categories")
    allow_aggressive = form.get("allow_aggressive") == "on"
    unrestricted = form.get("unrestricted") == "on"
    if unrestricted:
        ent = Entitlements.unrestricted()
    else:
        ent = Entitlements(categories=set(c for c in categories if c in TEST_CATALOG),
                           tests=set(), allow_aggressive=allow_aggressive,
                           max_targets=int(form.get("max_targets", 10) or 10),
                           max_concurrency=int(form.get("max_concurrency", 2) or 2))
    client.entitlements = entitlements_to_dict(ent)
    db.commit()
    audit(db, admin.email, "set_rights",
          f"client={client.email} agressif={ent.allow_aggressive} unrestricted={unrestricted}")
    return RedirectResponse(f"/admin/clients/{client_id}", status_code=303)


@app.post("/admin/clients/{client_id}/targets")
async def admin_add_target(client_id: int, request: Request,
                           admin: User = Depends(require_admin),
                           db: Session = Depends(get_db)):
    client = db.get(User, client_id)
    if not client:
        raise HTTPException(404)
    form = await request.form()
    raw = (form.get("host") or "").strip()
    basis = form.get("basis", "written")
    reference = (form.get("reference") or "").strip()
    try:
        host = host_from_target(raw)
        resolve_and_check(host, allow_private=False)   # jamais une IP interne
    except SafetyError as exc:
        raise HTTPException(400, str(exc))
    if basis in ("written", "override") and not reference:
        raise HTTPException(400, "Une référence/justification écrite est exigée.")
    t = Target(host=host.lower(), client_id=client.id, basis=basis,
               reference=reference, added_by=admin.email)
    db.add(t)
    db.commit()
    audit(db, admin.email, "add_target", f"{host} -> {client.email} ({basis})")
    return RedirectResponse(f"/admin/clients/{client_id}", status_code=303)


@app.post("/admin/clients/{client_id}/targets/{target_id}/delete")
def admin_del_target(client_id: int, target_id: int,
                     admin: User = Depends(require_admin),
                     db: Session = Depends(get_db)):
    t = db.get(Target, target_id)
    if t and t.client_id == client_id:
        db.delete(t)
        db.commit()
        audit(db, admin.email, "del_target", f"{t.host}")
    return RedirectResponse(f"/admin/clients/{client_id}", status_code=303)


@app.post("/admin/clients/{client_id}/scan")
def admin_scan(client_id: int, admin: User = Depends(require_admin),
               target: str = Form(...), profile: str = Form("standard"),
               db: Session = Depends(get_db)):
    """L'admin lance un scan À LA PLACE du client, avec TOUS les tests
    (droits « sans restriction »). La barrière légale reste : la cible doit
    être un domaine déjà autorisé pour ce client."""
    client = db.get(User, client_id)
    if not client or client.role != "client":
        raise HTTPException(404)
    t = db.query(Target).filter(Target.client_id == client.id,
                                Target.host == target.lower().strip()).first()
    if not t:
        raise HTTPException(403, "Cible non autorisée pour ce client")
    if profile not in PROFILES:
        profile = "standard"
    scan = Scan(client_id=client.id, target=f"https://{t.host}", profile=profile,
                status="queued", by_admin=True, initiator=admin.email)
    db.add(scan)
    db.commit()
    audit(db, admin.email, "admin_scan",
          f"{t.host} profil={profile} pour {client.email} (tous tests, cible autorisée)")
    enqueue_scan(scan.id)
    return RedirectResponse(f"/scan/{scan.id}", status_code=303)


@app.post("/admin/clients/{client_id}/suspend")
def admin_suspend(client_id: int, reason: str = Form("abus"),
                  admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    client = db.get(User, client_id)
    if not client:
        raise HTTPException(404)
    client.suspended = True
    client.suspended_reason = reason
    client.entitlements = entitlements_to_dict(Entitlements(categories=set()))
    db.commit()
    audit(db, admin.email, "suspend", f"{client.email}: {reason}")
    return RedirectResponse(f"/admin/clients/{client_id}", status_code=303)


@app.post("/admin/clients/{client_id}/reactivate")
def admin_reactivate(client_id: int, plan: str = Form("gratuit"),
                     admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    client = db.get(User, client_id)
    if not client:
        raise HTTPException(404)
    client.suspended = False
    client.suspended_reason = ""
    client.plan = plan if plan in PLANS else "gratuit"
    client.entitlements = entitlements_to_dict(Entitlements.from_plan(client.plan))
    db.commit()
    audit(db, admin.email, "reactivate", f"{client.email} plan={client.plan}")
    return RedirectResponse(f"/admin/clients/{client_id}", status_code=303)


# --------------------------------------------------------------------------- #
# Checklist anti-fraude (remparts opérationnels) + criblage sanctions consenti
# --------------------------------------------------------------------------- #
@app.post("/admin/clients/{client_id}/checklist")
async def admin_checklist(client_id: int, request: Request,
                          admin: User = Depends(require_admin),
                          db: Session = Depends(get_db)):
    client = db.get(User, client_id)
    if not client:
        raise HTTPException(404)
    form = await request.form()
    client.kyc_identity = form.get("kyc_identity") == "on"
    client.kyc_deposit = form.get("kyc_deposit") == "on"
    client.kyc_authorization = form.get("kyc_authorization") == "on"
    client.kyc_note = (form.get("kyc_note") or "")[:2000]
    db.commit()
    audit(db, admin.email, "checklist",
          f"{client.email} id={client.kyc_identity} acompte={client.kyc_deposit} "
          f"autorisation={client.kyc_authorization}")
    return RedirectResponse(f"/admin/clients/{client_id}", status_code=303)


@app.post("/admin/clients/{client_id}/screen")
def admin_screen(client_id: int, admin: User = Depends(require_admin),
                 nom: str = Form(...), prenom: str = Form(""),
                 dob: str = Form(""), country: str = Form(""),
                 consent: str = Form(""), consent_note: str = Form(""),
                 db: Session = Depends(get_db)):
    """Crible une personne (nom/prénom) contre les listes publiques officielles.
    Le consentement / l'information de la personne est OBLIGATOIRE et enregistré."""
    client = db.get(User, client_id)
    if not client:
        raise HTTPException(404)
    if consent != "on":
        raise HTTPException(400, "Le consentement / l'information de la personne est "
                                 "obligatoire avant tout criblage.")
    nom = nom.strip()
    prenom = prenom.strip()
    if not nom:
        raise HTTPException(400, "Nom requis.")
    # trace du consentement (RGPD)
    db.add(ConsentRecord(client_id=client.id,
                         scope="criblage anti-fraude (sanctions)",
                         signed_by=f"{prenom} {nom}".strip(),
                         document_ref=consent_note.strip()[:255]))
    sc = Screening(client_id=client.id, subject_nom=nom[:120], subject_prenom=prenom[:120],
                   subject_dob=dob.strip()[:20], subject_country=country.strip()[:60],
                   consent_confirmed=True, consent_note=consent_note.strip()[:255],
                   status="queued", created_by=admin.email)
    db.add(sc)
    db.commit()
    audit(db, admin.email, "screen", f"{prenom} {nom} pour client {client.email} (consenti)")
    enqueue_screening(sc.id)
    return RedirectResponse(f"/admin/screening/{sc.id}", status_code=303)


@app.get("/admin/screening/{screening_id}", response_class=HTMLResponse)
def admin_screening(screening_id: int, request: Request,
                    admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    sc = db.get(Screening, screening_id)
    if not sc:
        raise HTTPException(404)
    client = db.get(User, sc.client_id) if sc.client_id else None
    return templates.TemplateResponse(request, "screening_detail.html", {
        "request": request, "admin": admin, "sc": sc, "client": client,
        "app_name": settings.app_name,
    })


@app.get("/admin/screening/{screening_id}/status")
def admin_screening_status(screening_id: int, admin: User = Depends(require_admin),
                           db: Session = Depends(get_db)):
    sc = db.get(Screening, screening_id)
    if not sc:
        raise HTTPException(404)
    return {"status": sc.status, "count": (sc.result or {}).get("count", 0)}


@app.get("/admin/screening/{screening_id}/download")
def admin_screening_download(screening_id: int, admin: User = Depends(require_admin),
                            db: Session = Depends(get_db)):
    sc = db.get(Screening, screening_id)
    if not sc or sc.status != "done":
        raise HTTPException(404)
    r = sc.result or {}
    lines = [
        "RAPPORT DE CRIBLAGE ANTI-FRAUDE — CONFIDENTIEL",
        "=" * 48,
        f"Sujet          : {(sc.subject_prenom + ' ' + sc.subject_nom).strip()}",
        f"Naissance      : {sc.subject_dob or '—'}",
        f"Pays           : {sc.subject_country or '—'}",
        f"Consentement   : {'OUI' if sc.consent_confirmed else 'NON'}"
        + (f" ({sc.consent_note})" if sc.consent_note else ""),
        f"Lancé par      : {sc.created_by}",
        f"Sources        : {', '.join(r.get('sources', []))}",
        f"Correspondances: {r.get('count', 0)}",
        "",
        "ATTENTION : une correspondance est une POSSIBILITÉ (risque d'homonyme).",
        "La décision appartient à un humain. L'absence de correspondance ne garantit",
        "rien. À supprimer après consultation (RGPD).",
        "-" * 48,
    ]
    for m in r.get("matches", []):
        lines.append(f"[{m['score']}%] {m['name']} — {m['source']} ({m['program']})")
    if not r.get("matches"):
        lines.append("Aucune correspondance sur les listes consultées.")
    body = "\n".join(lines).encode("utf-8")
    audit(db, admin.email, "screen_download", f"screening #{sc.id}")
    return Response(content=body, media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="criblage_{sc.id}.txt"'})


@app.post("/admin/screening/{screening_id}/delete")
def admin_screening_delete(screening_id: int, admin: User = Depends(require_admin),
                           db: Session = Depends(get_db)):
    sc = db.get(Screening, screening_id)
    cid = sc.client_id if sc else None
    if sc:
        db.delete(sc)
        db.commit()
        audit(db, admin.email, "screen_delete", f"screening #{screening_id}")
    return RedirectResponse(f"/admin/clients/{cid}" if cid else "/admin", status_code=303)
