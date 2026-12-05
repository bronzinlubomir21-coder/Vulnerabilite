"""Test TLS/SSL intégré (socket ssl natif) : version du protocole, expiration
et validité du certificat, redirection HTTP->HTTPS."""
from __future__ import annotations

import datetime
import socket
import ssl
from typing import Iterable
from urllib.parse import urlparse

from ..models import Finding, Severity
from .base import Module, register


@register
class TlsConfig(Module):
    test_id = "tls_config"

    def _host_port(self) -> tuple[str, int]:
        p = urlparse(self.ctx.target if "://" in self.ctx.target else f"https://{self.ctx.target}")
        return p.hostname, p.port or (443 if p.scheme == "https" else 80)

    def run(self) -> Iterable[Finding]:
        host, port = self._host_port()
        if not host:
            return
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    version = ssock.version()
                    cert = ssock.getpeercert()
        except ssl.SSLCertVerificationError as exc:
            yield self.finding("Certificat TLS invalide", Severity.HIGH,
                               cwe="CWE-295", confidence="high", evidence=str(exc),
                               remediation="Installez un certificat valide et non expiré, "
                                           "chaîne complète.")
            return
        except Exception as exc:
            yield self.finding("Connexion TLS impossible", Severity.INFO,
                               evidence=str(exc), confidence="low")
            return

        # Version de protocole
        if version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            yield self.finding(f"Protocole TLS obsolète : {version}", Severity.MEDIUM,
                               cwe="CWE-327", confidence="high",
                               remediation="Désactivez tout ce qui est antérieur à TLS 1.2.")

        # Expiration du certificat
        not_after = cert.get("notAfter") if cert else None
        if not_after:
            try:
                exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days = (exp - datetime.datetime.utcnow()).days
                if days < 0:
                    yield self.finding("Certificat TLS expiré", Severity.HIGH,
                                       cwe="CWE-298", confidence="high",
                                       evidence=f"Expiré depuis {-days} j ({not_after})",
                                       remediation="Renouvelez le certificat.")
                elif days < 15:
                    yield self.finding(f"Certificat TLS expire dans {days} j",
                                       Severity.LOW, confidence="high",
                                       evidence=not_after,
                                       remediation="Renouvelez avant expiration.")
            except ValueError:
                pass

        # Redirection HTTP -> HTTPS
        http_url = f"http://{host}/"
        r = self.ctx.http.request(http_url, allow_redirects=False)
        loc = (r.header("location") or "").lower()
        if r.status and r.status < 300 and not loc.startswith("https"):
            yield self.finding("HTTP ne redirige pas vers HTTPS", Severity.MEDIUM,
                               cwe="CWE-319", confidence="medium",
                               evidence=f"GET {http_url} -> {r.status}",
                               remediation="Forcez la redirection 301 vers HTTPS + HSTS.")
