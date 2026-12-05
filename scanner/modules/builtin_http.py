"""Tests HTTP intégrés (pure Python, aucun outil externe) : en-têtes, cookies,
CORS, clickjacking, méthodes HTTP."""
from __future__ import annotations

from typing import Iterable

from ..models import Finding, Severity
from .base import Module, register


@register
class SecurityHeaders(Module):
    test_id = "security_headers"

    CHECKS = {
        "content-security-policy": (Severity.MEDIUM, "CSP absente",
            "Ajoutez une politique Content-Security-Policy pour limiter XSS et injections."),
        "strict-transport-security": (Severity.MEDIUM, "HSTS absent",
            "Ajoutez Strict-Transport-Security pour forcer HTTPS."),
        "x-content-type-options": (Severity.LOW, "X-Content-Type-Options absent",
            "Ajoutez 'X-Content-Type-Options: nosniff'."),
        "referrer-policy": (Severity.LOW, "Referrer-Policy absent",
            "Ajoutez une Referrer-Policy (ex. strict-origin-when-cross-origin)."),
        "permissions-policy": (Severity.INFO, "Permissions-Policy absent",
            "Restreignez les API du navigateur via Permissions-Policy."),
    }

    def run(self) -> Iterable[Finding]:
        resp = self.ctx.http.request(self.ctx.target)
        if resp.status == 0:
            return
        present = {k.lower() for k in resp.headers}
        for hdr, (sev, title, fix) in self.CHECKS.items():
            if hdr not in present:
                yield self.finding(title, sev, cwe="CWE-693", confidence="high",
                                   description=f"En-tête '{hdr}' absent de la réponse.",
                                   remediation=fix)
        # Divulgation de techno
        for hdr in ("server", "x-powered-by", "x-aspnet-version"):
            val = resp.header(hdr)
            if val:
                yield self.finding(f"Divulgation de version via '{hdr}'", Severity.INFO,
                                   evidence=f"{hdr}: {val}", cwe="CWE-200",
                                   remediation=f"Masquez ou neutralisez l'en-tête '{hdr}'.")


@register
class Clickjacking(Module):
    test_id = "clickjacking"

    def run(self) -> Iterable[Finding]:
        resp = self.ctx.http.request(self.ctx.target)
        if resp.status == 0:
            return
        xfo = resp.header("x-frame-options")
        csp = (resp.header("content-security-policy") or "").lower()
        if not xfo and "frame-ancestors" not in csp:
            yield self.finding("Protection anti-clickjacking absente", Severity.MEDIUM,
                               cwe="CWE-1021", confidence="high",
                               description="Ni X-Frame-Options ni CSP frame-ancestors.",
                               remediation="Ajoutez 'X-Frame-Options: DENY' ou CSP "
                                           "'frame-ancestors none'.")


@register
class Cookies(Module):
    test_id = "cookies"

    def run(self) -> Iterable[Finding]:
        resp = self.ctx.http.request(self.ctx.target)
        if resp.status == 0:
            return
        cookies = [v for k, v in resp.headers.items() if k.lower() == "set-cookie"]
        # http.client regroupe parfois les Set-Cookie ; on découpe prudemment
        raw = resp.header("set-cookie")
        if raw and raw not in cookies:
            cookies.append(raw)
        for c in cookies:
            name = c.split("=", 1)[0].strip()
            low = c.lower()
            missing = []
            if "secure" not in low:
                missing.append("Secure")
            if "httponly" not in low:
                missing.append("HttpOnly")
            if "samesite" not in low:
                missing.append("SameSite")
            if missing:
                yield self.finding(
                    f"Cookie '{name}' sans {', '.join(missing)}", Severity.LOW,
                    cwe="CWE-614", confidence="high", evidence=c[:200],
                    remediation="Ajoutez les attributs Secure, HttpOnly et SameSite.")


@register
class Cors(Module):
    test_id = "cors"

    def run(self) -> Iterable[Finding]:
        evil = "https://vulnscan-cors-probe.example"
        resp = self.ctx.http.request(self.ctx.target, headers={"Origin": evil})
        if resp.status == 0:
            return
        acao = resp.header("access-control-allow-origin")
        acac = (resp.header("access-control-allow-credentials") or "").lower()
        if acao == "*" and acac == "true":
            yield self.finding("CORS dangereux : '*' avec credentials", Severity.HIGH,
                               cwe="CWE-942", confidence="high",
                               evidence=f"ACAO={acao}, ACAC={acac}",
                               remediation="N'autorisez pas '*' avec credentials ; "
                                           "listez des origines précises.")
        elif acao == evil:
            yield self.finding("CORS reflète l'Origin de la requête", Severity.MEDIUM,
                               cwe="CWE-942", confidence="high",
                               evidence=f"Origin envoyée reflétée dans ACAO: {acao}",
                               remediation="Validez l'Origin contre une liste blanche.")


@register
class HttpMethods(Module):
    test_id = "http_methods"

    def run(self) -> Iterable[Finding]:
        resp = self.ctx.http.request(self.ctx.target, method="OPTIONS")
        allow = resp.header("allow") or ""
        risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH")
                 if m in allow.upper()]
        if risky:
            yield self.finding(f"Méthodes HTTP à risque autorisées : {', '.join(risky)}",
                               Severity.MEDIUM, cwe="CWE-650",
                               evidence=f"Allow: {allow}",
                               remediation="Désactivez les méthodes inutiles côté serveur.")
