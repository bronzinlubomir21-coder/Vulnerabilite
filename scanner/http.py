"""Client HTTP minimal, sans dépendance, avec limitation de débit et garde santé.

On s'appuie sur urllib pour que le moteur tourne même sans 'requests'. Chaque
requête passe par le RateLimiter et nourrit le HealthGuard.
"""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass

from .safety import RateLimiter, HealthGuard

DEFAULT_UA = "VulnScan/0.1 (+authorized security testing)"


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    error: str = ""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header(self, name: str) -> str | None:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return None


class HttpClient:
    def __init__(self, rate: RateLimiter | None = None, guard: HealthGuard | None = None,
                 timeout: int = 15, verify_tls: bool = True, max_body: int = 1_000_000):
        self.rate = rate or RateLimiter(5)
        self.guard = guard or HealthGuard()
        self.timeout = timeout
        self.max_body = max_body
        self._ctx = ssl.create_default_context()
        if not verify_tls:
            self._ctx.check_hostname = False
            self._ctx.verify_mode = ssl.CERT_NONE

    def request(self, url: str, method: str = "GET", headers: dict | None = None,
                data: bytes | None = None, allow_redirects: bool = True) -> Response:
        self.rate.wait()
        hdrs = {"User-Agent": DEFAULT_UA}
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(url, method=method, headers=hdrs, data=data)

        opener = urllib.request.build_opener()
        if not allow_redirects:
            class _NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *a, **k):  # noqa: ANN002
                    return None
            opener = urllib.request.build_opener(_NoRedirect)

        try:
            with opener.open(req, timeout=self.timeout, context=self._ctx) as resp:  # noqa: S310
                body = resp.read(self.max_body)
                self.guard.ok()
                return Response(url=resp.geturl(), status=resp.status,
                                headers=dict(resp.headers.items()), body=body)
        except urllib.error.HTTPError as exc:
            self.guard.ok()  # une réponse HTTP d'erreur = serveur vivant
            body = b""
            try:
                body = exc.read(self.max_body)
            except Exception:
                pass
            return Response(url=url, status=exc.code,
                            headers=dict(exc.headers.items()) if exc.headers else {},
                            body=body)
        except Exception as exc:  # timeout, reset, DNS…
            stop = self.guard.error()
            msg = f"{type(exc).__name__}: {exc}"
            if stop:
                msg += " [HealthGuard: trop d'erreurs, scan mis en pause]"
            return Response(url=url, status=0, headers={}, body=b"", error=msg)
