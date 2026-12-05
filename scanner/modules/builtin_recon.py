"""Reconnaissance intégrée : empreinte technologique à partir des réponses HTTP
(sans outil externe)."""
from __future__ import annotations

import re
from typing import Iterable

from ..models import Finding, Severity
from .base import Module, register


TECH_SIGNS = {
    "WordPress": [re.compile(r"/wp-content/"), re.compile(r'name="generator" content="WordPress')],
    "Joomla": [re.compile(r"/media/jui/"), re.compile(r"Joomla!")],
    "Drupal": [re.compile(r"Drupal.settings"), re.compile(r"/sites/default/files/")],
    "Laravel": [re.compile(r"laravel_session"), re.compile(r"XSRF-TOKEN")],
    "React": [re.compile(r"react(?:-dom)?\.(?:production|development)")],
    "Vue.js": [re.compile(r"__vue__|data-v-[0-9a-f]{8}")],
    "jQuery": [re.compile(r"jquery[.-]")],
    "PHP": [re.compile(r"PHPSESSID")],
    "ASP.NET": [re.compile(r"__VIEWSTATE|ASP\.NET")],
}


@register
class TechFingerprint(Module):
    test_id = "tech_fingerprint"

    def run(self) -> Iterable[Finding]:
        resp = self.ctx.http.request(self.ctx.target)
        if resp.status == 0:
            return
        body = resp.text
        detected = []
        for tech, pats in TECH_SIGNS.items():
            if any(p.search(body) for p in pats):
                detected.append(tech)
        # indices d'en-têtes
        server = resp.header("server")
        powered = resp.header("x-powered-by")
        extra = ", ".join(filter(None, [server, powered]))

        if detected or extra:
            desc = "Technologies détectées : " + ", ".join(detected) if detected else ""
            if extra:
                desc += (" | " if desc else "") + f"En-têtes : {extra}"
            yield self.finding("Empreinte technologique", Severity.INFO,
                               confidence="medium", description=desc,
                               remediation="Information de reconnaissance. Réduisez la "
                                           "divulgation de versions quand c'est possible.")

        # WordPress : version via generator
        m = re.search(r'content="WordPress ([0-9.]+)"', body)
        if m:
            yield self.finding(f"WordPress {m.group(1)} détecté", Severity.INFO,
                               confidence="high", evidence=m.group(0),
                               remediation="Gardez WordPress et ses extensions à jour ; "
                                           "un scan WPScan ciblé est recommandé.")
