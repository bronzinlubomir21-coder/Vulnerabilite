"""Tests actifs légers (pure Python) : redirection ouverte, traversée de chemin,
injection d'en-tête (CRLF), limitation de débit, énumération DNS.

Ces tests envoient des requêtes : ils n'entrent dans un scan qu'après vérification
de la cible (gérée en amont par le moteur)."""
from __future__ import annotations

import socket
import time
from typing import Iterable
from urllib.parse import urljoin, urlparse

from ..models import Finding, Severity
from .base import Module, register


@register
class OpenRedirect(Module):
    test_id = "open_redirect"

    PARAMS = ("next", "url", "redirect", "redir", "return", "returnUrl", "dest", "destination", "continue")

    def run(self) -> Iterable[Finding]:
        evil = "https://vulnscan-redirect.example/"
        for p in self.PARAMS:
            test = f"{self.ctx.target}/?{p}={evil}"
            r = self.ctx.http.request(test, allow_redirects=False)
            loc = r.header("location") or ""
            if r.status in (301, 302, 303, 307, 308) and loc.startswith(evil):
                yield self.finding(f"Redirection ouverte via le paramètre '{p}'",
                                   Severity.MEDIUM, cwe="CWE-601", confidence="high",
                                   evidence=f"{p}={evil} -> Location: {loc}",
                                   remediation="Validez l'URL de redirection contre une "
                                               "liste blanche d'hôtes.")
                return


@register
class PathTraversal(Module):
    test_id = "path_traversal"

    PARAMS = ("file", "path", "page", "doc", "download", "template", "lang", "view")
    PAYLOADS = ("../../../../etc/passwd", "....//....//....//etc/passwd",
                "..%2f..%2f..%2fetc%2fpasswd")
    SIGN = ("root:x:0:0:", "root:*:0:0:")

    def run(self) -> Iterable[Finding]:
        for p in self.PARAMS:
            for payload in self.PAYLOADS:
                test = f"{self.ctx.target}/?{p}={payload}"
                r = self.ctx.http.request(test)
                if r.status == 200 and any(s in r.text for s in self.SIGN):
                    yield self.finding(f"Traversée de chemin via '{p}'", Severity.HIGH,
                                       cwe="CWE-22", confidence="high",
                                       evidence=f"{p}={payload} révèle /etc/passwd",
                                       remediation="N'utilisez jamais une entrée pour "
                                                   "construire un chemin ; liste blanche.")
                    return


@register
class HeaderInjection(Module):
    test_id = "header_injection"

    def run(self) -> Iterable[Finding]:
        # CRLF dans un paramètre reflété dans un en-tête de réponse
        payload = "%0d%0aVulnScan-Probe:injected"
        r = self.ctx.http.request(f"{self.ctx.target}/?url={payload}", allow_redirects=False)
        if r.header("vulnscan-probe") == "injected":
            yield self.finding("Injection d'en-tête HTTP (CRLF)", Severity.MEDIUM,
                               cwe="CWE-113", confidence="high",
                               evidence="En-tête 'VulnScan-Probe' injecté via CRLF",
                               remediation="Filtrez CR/LF des valeurs placées en en-tête.")


@register
class RateLimitTest(Module):
    test_id = "rate_limit_test"

    def run(self) -> Iterable[Finding]:
        # 12 requêtes rapides sur la racine : si aucune n'est limitée (429), on signale.
        # Respecte quand même le RateLimiter global du client HTTP.
        statuses = []
        for _ in range(12):
            r = self.ctx.http.request(self.ctx.target)
            statuses.append(r.status)
            if r.status == 0:
                return
        if 429 not in statuses:
            yield self.finding("Aucune limitation de débit détectée", Severity.LOW,
                               cwe="CWE-770", confidence="low",
                               evidence="12 requêtes rapides, aucun 429",
                               remediation="Ajoutez une limitation de débit sur les "
                                           "points sensibles (login, API).")


@register
class DnsEnum(Module):
    test_id = "dns_enum"

    SUB = ("www", "mail", "ftp", "dev", "staging", "test", "admin", "api",
           "vpn", "webmail", "cpanel", "portal", "m", "shop", "blog")

    def run(self) -> Iterable[Finding]:
        host = urlparse(self.ctx.target if "://" in self.ctx.target
                        else f"//{self.ctx.target}").hostname or ""
        if not host:
            return
        found = []
        for sub in self.SUB:
            fqdn = f"{sub}.{host}"
            try:
                ip = socket.gethostbyname(fqdn)
                found.append(f"{fqdn} -> {ip}")
            except Exception:
                continue
        if found:
            yield self.finding(f"Sous-domaines découverts ({len(found)})", Severity.INFO,
                               confidence="high",
                               description="Surface d'attaque élargie.",
                               evidence="\n".join(found[:20]),
                               remediation="Vérifiez que chaque sous-domaine exposé est "
                                           "voulu et à jour.")
