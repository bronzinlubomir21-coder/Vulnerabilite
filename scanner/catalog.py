"""Catalogue complet des tests et droits par compte.

Deux notions :
  - TEST_CATALOG : tous les tests disponibles, rangés par catégorie.
  - Account/Entitlements : ce qu'un client a le droit de lancer. L'admin crée
    le compte avec un jeu de droits (souvent depuis un forfait) et peut les
    modifier à tout moment (ajouter/retirer des tests ou des catégories).

L'enforcement se fait dans engine.py : un module non autorisé est ignoré avec
la raison « non souscrit », et le profil « agressif » exige en plus que la
cible soit vérifiée (voir authorization.py).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict


# --- Catalogue : catégorie -> { id_module: (libellé, actif/passif, agressif?) }
# passive = lit seulement les réponses ; active = envoie des attaques ;
# aggressive = brute-force / fuzzing lourd (exige cible vérifiée).
TEST_CATALOG: dict[str, dict[str, dict]] = {
    "reconnaissance": {
        "tech_fingerprint": {"label": "Empreinte techno (CMS, serveur, versions)", "mode": "passive"},
        "whatweb":          {"label": "WhatWeb", "mode": "passive"},
        "dns_enum":         {"label": "Énumération DNS", "mode": "passive"},
        "subdomain_enum":   {"label": "Découverte de sous-domaines", "mode": "passive"},
        "port_scan":        {"label": "Scan de ports/services (Nmap)", "mode": "active"},
    },
    "osint": {  # cadré sur le domaine autorisé, sources publiques, passif
        "osint_whois_rdap":     {"label": "Enregistrement du domaine (WHOIS/RDAP public)", "mode": "passive"},
        "osint_dns":            {"label": "Empreinte DNS (MX, NS, TXT)", "mode": "passive"},
        "osint_email_spoofing": {"label": "Anti-usurpation e-mail (SPF, DMARC)", "mode": "passive"},
        "osint_subdomains_ct":  {"label": "Sous-domaines via Certificate Transparency", "mode": "passive"},
        "osint_exposed_emails": {"label": "Adresses e-mail exposées sur le site (masquées)", "mode": "passive"},
    },
    "transport_tls": {
        "tls_config":  {"label": "Config TLS/SSL (intégré)", "mode": "passive"},
        "testssl":     {"label": "testssl.sh (TLS approfondi)", "mode": "passive"},
        "sslyze":      {"label": "sslyze", "mode": "passive"},
    },
    "config_http": {
        "security_headers":  {"label": "En-têtes de sécurité (CSP, HSTS…)", "mode": "passive"},
        "cookies":           {"label": "Attributs des cookies", "mode": "passive"},
        "cors":              {"label": "Configuration CORS", "mode": "passive"},
        "http_methods":      {"label": "Méthodes HTTP (TRACE, PUT, DELETE)", "mode": "active"},
        "directory_listing": {"label": "Listing de répertoires", "mode": "passive"},
        "clickjacking":      {"label": "Clickjacking (frame protection)", "mode": "passive"},
    },
    "exposition": {
        "sensitive_files":    {"label": "Fichiers sensibles exposés", "mode": "active"},
        "git_exposure":       {"label": "Dépôt .git exposé", "mode": "active"},
        "env_exposure":       {"label": "Fichier .env exposé", "mode": "active"},
        "backup_files":       {"label": "Sauvegardes exposées (.zip, .bak)", "mode": "active"},
        "secrets_in_response": {"label": "Secrets/clés dans les réponses", "mode": "passive"},
    },
    "decouverte": {
        "spider":          {"label": "Exploration du site (ZAP spider)", "mode": "active"},
        "dir_bruteforce":  {"label": "Fuzzing de répertoires (ffuf)", "mode": "active"},
        "param_discovery": {"label": "Découverte de paramètres", "mode": "active"},
    },
    "cve_connues": {
        "nuclei": {"label": "Nuclei (milliers de modèles CVE)", "mode": "active"},
        "nikto":  {"label": "Nikto", "mode": "active"},
        "wpscan": {"label": "WPScan (WordPress)", "mode": "active"},
    },
    "injections_owasp": {
        "sqli":               {"label": "Injection SQL (détection)", "mode": "active"},
        "sqli_confirm":       {"label": "Injection SQL (confirmation sqlmap)", "mode": "aggressive"},
        "xss":                {"label": "XSS (dalfox/ZAP)", "mode": "active"},
        "command_injection":  {"label": "Injection de commandes (commix)", "mode": "aggressive"},
        "ssrf":               {"label": "SSRF", "mode": "active"},
        "xxe":                {"label": "XXE", "mode": "active"},
        "path_traversal":     {"label": "Traversée de répertoire", "mode": "active"},
        "template_injection": {"label": "Injection de template (SSTI)", "mode": "active"},
        "ldap_injection":     {"label": "Injection LDAP", "mode": "active"},
        "header_injection":   {"label": "Injection d'en-têtes / CRLF", "mode": "active"},
    },
    "authentification": {
        "auth_tests":    {"label": "Tests d'authentification", "mode": "active"},
        "session_tests": {"label": "Gestion de session", "mode": "active"},
        "jwt_tests":     {"label": "Jetons JWT", "mode": "active"},
        "default_creds": {"label": "Identifiants par défaut", "mode": "active"},
    },
    "brute_force": {  # catégorie agressive : exige cible vérifiée + droit explicite
        "login_bruteforce":     {"label": "Brute-force formulaire de connexion", "mode": "aggressive"},
        "ssh_bruteforce":       {"label": "Brute-force SSH", "mode": "aggressive"},
        "ftp_bruteforce":       {"label": "Brute-force FTP", "mode": "aggressive"},
        "service_bruteforce":   {"label": "Brute-force services (Hydra)", "mode": "aggressive"},
        "subdomain_bruteforce": {"label": "Brute-force sous-domaines (lourd)", "mode": "aggressive"},
    },
    "logique_applicative": {
        "open_redirect":   {"label": "Redirection ouverte", "mode": "active"},
        "csrf":            {"label": "CSRF", "mode": "active"},
        "rate_limit_test": {"label": "Absence de limitation de débit", "mode": "active"},
    },
    "api": {
        "graphql_tests": {"label": "Sécurité GraphQL", "mode": "active"},
        "rest_api_tests": {"label": "Sécurité API REST", "mode": "active"},
    },
    "infrastructure": {
        "nmap_vuln": {"label": "Scripts de vuln Nmap (NSE)", "mode": "active"},
    },
}


def all_test_ids() -> list[str]:
    return [tid for cat in TEST_CATALOG.values() for tid in cat]


def all_categories() -> list[str]:
    return list(TEST_CATALOG)


def test_mode(test_id: str) -> str:
    for cat in TEST_CATALOG.values():
        if test_id in cat:
            return cat[test_id]["mode"]
    return "active"


def category_of(test_id: str) -> str | None:
    for name, cat in TEST_CATALOG.items():
        if test_id in cat:
            return name
    return None


# --- Forfaits : modèles de droits que l'admin applique à un compte ----------
PLANS: dict[str, dict] = {
    "gratuit": {
        "label": "Gratuit",
        "categories": ["reconnaissance", "transport_tls", "config_http"],
        "tests": ["secrets_in_response", "osint_email_spoofing"],
        "max_targets": 1,
        "allow_aggressive": False,
        "max_concurrency": 1,
    },
    "pro": {
        "label": "Pro",
        "categories": ["reconnaissance", "osint", "transport_tls", "config_http",
                       "exposition", "decouverte", "cve_connues",
                       "injections_owasp", "authentification",
                       "logique_applicative", "api"],
        "tests": [],
        "max_targets": 10,
        "allow_aggressive": False,  # agressif exclu même si catégorie présente
        "max_concurrency": 2,
    },
    "agence": {
        "label": "Agence",
        "categories": list(TEST_CATALOG),  # tout, brute-force compris
        "tests": [],
        "max_targets": 100,
        "allow_aggressive": True,
        "max_concurrency": 4,
    },
}


# --- Profils de scan : filtrent par MODE de test et règlent l'intensité -----
# Le choix final = tests du profil ∩ tests autorisés par le compte.
PROFILES: dict[str, dict] = {
    "rapide": {
        "label": "Rapide",
        "modes": {"passive"},
        "rate": 3,
        "options": {"nuclei_severity": "critical,high"},
    },
    "standard": {
        "label": "Standard",
        "modes": {"passive", "active"},
        "rate": 5,
        "options": {"nuclei_severity": "critical,high,medium"},
    },
    "complet": {
        "label": "Complet",
        "modes": {"passive", "active"},
        "rate": 8,
        "options": {"nuclei_severity": "critical,high,medium,low"},
    },
    "agressif": {
        "label": "Agressif",
        "modes": {"passive", "active", "aggressive"},
        "rate": 8,
        "options": {"nuclei_severity": "critical,high,medium,low",
                    "nmap_vuln": True, "sqlmap_level": 2, "sqlmap_risk": 2},
    },
}


def profile_modes(profile: str) -> set[str]:
    return set(PROFILES.get(profile, PROFILES["standard"])["modes"])


@dataclass
class Entitlements:
    """Ce qu'un compte a le droit de lancer. Modifiable par l'admin à tout moment."""
    categories: set[str] = field(default_factory=set)
    tests: set[str] = field(default_factory=set)      # tests individuels en plus
    allow_aggressive: bool = False
    max_targets: int = 1
    max_concurrency: int = 1

    @classmethod
    def from_plan(cls, plan_id: str) -> "Entitlements":
        p = PLANS[plan_id]
        return cls(
            categories=set(p["categories"]),
            tests=set(p.get("tests", [])),
            allow_aggressive=bool(p.get("allow_aggressive", False)),
            max_targets=int(p.get("max_targets", 1)),
            max_concurrency=int(p.get("max_concurrency", 1)),
        )

    @classmethod
    def unrestricted(cls) -> "Entitlements":
        """Mode « aucune restriction » d'intensité : tous les tests, brute-force
        compris, sans plafond. Ne touche PAS à la règle « cible autorisée » :
        le client reste limité aux domaines que l'admin lui a attribués."""
        return cls(
            categories=set(TEST_CATALOG),
            tests=set(all_test_ids()),
            allow_aggressive=True,
            max_targets=10_000,
            max_concurrency=8,
        )

    def permits(self, test_id: str) -> bool:
        """Le compte a-t-il le droit de lancer ce test ?"""
        cat = category_of(test_id)
        in_scope = (cat in self.categories) or (test_id in self.tests)
        if not in_scope:
            return False
        if test_mode(test_id) == "aggressive" and not self.allow_aggressive:
            return False
        return True

    # --- Modifications par l'admin -----------------------------------------
    def grant_category(self, name: str) -> None:
        if name in TEST_CATALOG:
            self.categories.add(name)

    def revoke_category(self, name: str) -> None:
        self.categories.discard(name)

    def grant_test(self, test_id: str) -> None:
        if category_of(test_id):
            self.tests.add(test_id)

    def revoke_test(self, test_id: str) -> None:
        self.tests.discard(test_id)

    def set_aggressive(self, enabled: bool) -> None:
        self.allow_aggressive = bool(enabled)

    def resolved_tests(self) -> list[str]:
        """Liste effective des tests autorisés, droits appliqués."""
        return [t for t in all_test_ids() if self.permits(t)]

    def lockdown(self) -> None:
        """Coupe tout d'un coup (abus constaté) : plus aucun test autorisé."""
        self.categories.clear()
        self.tests.clear()
        self.allow_aggressive = False
        self.max_concurrency = 1


@dataclass
class Account:
    """Compte client. Dans le site, c'est une ligne de base ; ici c'est l'objet
    que le moteur consulte pour savoir ce qui est permis."""
    client_id: str
    plan: str = "gratuit"
    entitlements: Entitlements = field(default_factory=lambda: Entitlements.from_plan("gratuit"))
    created_at: float = field(default_factory=time.time)
    suspended: bool = False
    suspended_reason: str = ""
    suspended_at: float | None = None

    @classmethod
    def create(cls, client_id: str, plan: str = "gratuit") -> "Account":
        return cls(client_id=client_id, plan=plan,
                   entitlements=Entitlements.from_plan(plan))

    # --- Coupe-circuit admin (abus) ----------------------------------------
    def suspend(self, reason: str) -> None:
        """Gèle le compte immédiatement : aucun scan ne peut plus partir."""
        self.suspended = True
        self.suspended_reason = reason.strip() or "non précisé"
        self.suspended_at = time.time()
        self.entitlements.lockdown()

    def reactivate(self, plan: str | None = None) -> None:
        self.suspended = False
        self.suspended_reason = ""
        self.suspended_at = None
        if plan:
            self.plan = plan
            self.entitlements = Entitlements.from_plan(plan)

    def can_scan(self) -> bool:
        return not self.suspended

    def to_dict(self) -> dict:
        d = asdict(self)
        d["entitlements"]["categories"] = sorted(self.entitlements.categories)
        d["entitlements"]["tests"] = sorted(self.entitlements.tests)
        return d
