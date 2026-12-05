"""Tests d'exposition intégrés : fichiers sensibles, .git/.env, sauvegardes,
listing de répertoire, secrets dans les réponses."""
from __future__ import annotations

import re
from typing import Iterable

from ..models import Finding, Severity
from .base import Module, register


# Chemins sensibles classiques -> (gravité, description)
SENSITIVE_PATHS = {
    "/.env": (Severity.CRITICAL, "Fichier .env exposé (identifiants probables)"),
    "/.git/config": (Severity.HIGH, "Dépôt Git exposé (.git/config)"),
    "/.git/HEAD": (Severity.HIGH, "Dépôt Git exposé (.git/HEAD)"),
    "/config.php.bak": (Severity.HIGH, "Sauvegarde de configuration exposée"),
    "/backup.zip": (Severity.HIGH, "Archive de sauvegarde exposée"),
    "/backup.tar.gz": (Severity.HIGH, "Archive de sauvegarde exposée"),
    "/db.sql": (Severity.CRITICAL, "Export de base de données exposé"),
    "/dump.sql": (Severity.CRITICAL, "Export de base de données exposé"),
    "/.htpasswd": (Severity.HIGH, "Fichier .htpasswd exposé"),
    "/.svn/entries": (Severity.MEDIUM, "Métadonnées SVN exposées"),
    "/wp-config.php.bak": (Severity.CRITICAL, "Sauvegarde wp-config exposée"),
    "/.DS_Store": (Severity.LOW, "Fichier .DS_Store exposé"),
    "/phpinfo.php": (Severity.MEDIUM, "phpinfo() exposé"),
    "/server-status": (Severity.MEDIUM, "Apache server-status exposé"),
    "/.aws/credentials": (Severity.CRITICAL, "Identifiants AWS exposés"),
    "/docker-compose.yml": (Severity.MEDIUM, "docker-compose.yml exposé"),
}

# Signatures de contenu confirmant une vraie exposition (pas une page d'erreur)
CONFIRM = {
    "/.env": re.compile(r"(?mi)^[A-Z0-9_]+\s*=|DB_PASSWORD|SECRET|API_KEY"),
    "/.git/config": re.compile(r"\[core\]|repositoryformatversion"),
    "/.git/HEAD": re.compile(r"ref:\s*refs/"),
    "/db.sql": re.compile(r"(?i)INSERT INTO|CREATE TABLE"),
    "/dump.sql": re.compile(r"(?i)INSERT INTO|CREATE TABLE"),
    "/phpinfo.php": re.compile(r"phpinfo\(\)|PHP Version"),
}


@register
class SensitiveFiles(Module):
    test_id = "sensitive_files"

    def run(self) -> Iterable[Finding]:
        for path, (sev, desc) in SENSITIVE_PATHS.items():
            resp = self.ctx.http.request(self.ctx.target + path)
            if resp.status != 200 or not resp.body:
                continue
            text = resp.text[:4000]
            pat = CONFIRM.get(path)
            confidence = "high" if (pat and pat.search(text)) else "medium"
            # évite les faux positifs : page HTML générique renvoyée en 200
            if confidence == "medium" and "<html" in text.lower() and path not in ("/phpinfo.php",):
                continue
            yield self.finding(desc, sev, cwe="CWE-538", confidence=confidence,
                               evidence=f"GET {path} -> 200 ({len(resp.body)} o)",
                               remediation=f"Bloquez l'accès public à {path} "
                                           "(règle serveur, hors racine web).")


@register
class GitExposure(Module):
    test_id = "git_exposure"

    def run(self) -> Iterable[Finding]:
        resp = self.ctx.http.request(self.ctx.target + "/.git/config")
        if resp.status == 200 and ("[core]" in resp.text or "repositoryformat" in resp.text):
            yield self.finding("Dépôt .git accessible publiquement", Severity.HIGH,
                               cwe="CWE-527", confidence="high",
                               evidence="/.git/config lisible",
                               remediation="Interdisez l'accès à /.git (le code source "
                                           "complet peut être reconstruit).")


@register
class EnvExposure(Module):
    test_id = "env_exposure"

    def run(self) -> Iterable[Finding]:
        resp = self.ctx.http.request(self.ctx.target + "/.env")
        if resp.status == 200 and CONFIRM["/.env"].search(resp.text):
            yield self.finding("Fichier .env accessible publiquement", Severity.CRITICAL,
                               cwe="CWE-538", confidence="high",
                               evidence="/.env contient des paires clé=valeur",
                               remediation="Retirez .env de la racine web et changez "
                                           "immédiatement tous les secrets qu'il contient.")


@register
class BackupFiles(Module):
    test_id = "backup_files"

    def run(self) -> Iterable[Finding]:
        from urllib.parse import urlparse
        host = urlparse(self.ctx.target if "://" in self.ctx.target
                        else f"//{self.ctx.target}").hostname or ""
        base = host.split(".")[0] if host else "site"
        candidates = [f"/{base}.zip", f"/{base}.tar.gz", "/www.zip", "/site.zip",
                      "/backup.sql", "/old.zip", "/public_html.zip"]
        for path in candidates:
            resp = self.ctx.http.request(self.ctx.target + path)
            ctype = (resp.header("content-type") or "").lower()
            if resp.status == 200 and ("zip" in ctype or "octet-stream" in ctype
                                       or "gzip" in ctype or "sql" in ctype):
                yield self.finding(f"Archive de sauvegarde exposée : {path}",
                                   Severity.HIGH, cwe="CWE-538", confidence="high",
                                   evidence=f"{path} -> 200 ({ctype})",
                                   remediation="Supprimez les archives de la racine web.")


@register
class DirectoryListing(Module):
    test_id = "directory_listing"

    def run(self) -> Iterable[Finding]:
        for path in ("/uploads/", "/files/", "/images/", "/backup/", "/old/", "/tmp/"):
            resp = self.ctx.http.request(self.ctx.target + path)
            if resp.status == 200 and "Index of /" in resp.text:
                yield self.finding(f"Listing de répertoire activé : {path}",
                                   Severity.MEDIUM, cwe="CWE-548", confidence="high",
                                   evidence=f"'Index of' trouvé sur {path}",
                                   remediation="Désactivez l'autoindex (Options -Indexes).")


SECRET_PATTERNS = {
    "Clé AWS": re.compile(r"AKIA[0-9A-Z]{16}"),
    "Clé privée": re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    "Token Google API": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "Token Slack": re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
    "JWT": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "Clé Stripe live": re.compile(r"sk_live_[0-9A-Za-z]{20,}"),
}


@register
class SecretsInResponse(Module):
    test_id = "secrets_in_response"

    def run(self) -> Iterable[Finding]:
        resp = self.ctx.http.request(self.ctx.target)
        if resp.status == 0:
            return
        text = resp.text
        for label, pat in SECRET_PATTERNS.items():
            m = pat.search(text)
            if m:
                frag = m.group(0)
                masked = frag[:6] + "…" + frag[-4:] if len(frag) > 12 else frag[:4] + "…"
                yield self.finding(f"Secret exposé dans la page : {label}",
                                   Severity.HIGH, cwe="CWE-200", confidence="medium",
                                   evidence=f"Motif détecté : {masked}",
                                   remediation="Retirez le secret du code/front et "
                                               "faites-le tourner (rotation).")
