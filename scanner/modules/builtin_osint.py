"""OSINT **cadré sur le domaine autorisé** (jamais de recherche de personne).

Principes (légal + RGPD) :
  - On n'interroge QUE le domaine de la cible autorisée (domain-scoped).
  - Sources publiques et passives : DNS public, logs de transparence de
    certificats (crt.sh), RDAP/WHOIS public, et la page d'accueil du site lui-même.
  - Aucune recherche « nom d'une personne -> tout trouver », aucun profilage
    d'individu, aucun agrégat de données personnelles.
  - Les adresses e-mail trouvées sur le site du client sont **masquées** dans la
    preuve (partie locale réduite), pour garder une empreinte minimale.

Un seul module couvre plusieurs entrées du catalogue (il tourne une fois).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from typing import Iterable
from urllib.parse import urlsplit

from ..models import Finding, Severity
from .base import Module, register


def _domain_of(target: str) -> str:
    host = urlsplit(target if "://" in target else f"https://{target}").hostname or target
    host = host.strip(".").lower()
    # retire un éventuel www. pour raisonner au niveau du domaine
    return host[4:] if host.startswith("www.") else host


def _dig(args: list[str], timeout: int = 8) -> list[str]:
    """Appelle dig (dnsutils) si présent ; renvoie les lignes non vides."""
    if shutil.which("dig") is None:
        return []
    try:
        out = subprocess.run(["dig", "+short", "+time=3", "+tries=1", *args],
                             capture_output=True, text=True, timeout=timeout)
        return [l.strip().strip('"') for l in out.stdout.splitlines() if l.strip()]
    except Exception:
        return []


def _mask_email(addr: str) -> str:
    """j.dupont@exemple.fr -> j***@exemple.fr (empreinte minimale, pré-RGPD)."""
    try:
        local, _, dom = addr.partition("@")
        if not local:
            return addr
        head = local[0]
        return f"{head}***@{dom}"
    except Exception:
        return "***"


@register
class OsintDomain(Module):
    """OSINT passif, cadré sur le domaine autorisé."""
    test_id = "osint_dns"
    covers = ["osint_whois_rdap", "osint_email_spoofing",
              "osint_subdomains_ct", "osint_exposed_emails"]

    def run(self) -> Iterable[Finding]:
        domain = _domain_of(self.ctx.target)
        if not domain or "." not in domain:
            return

        yield from self._rdap(domain)
        yield from self._dns(domain)
        yield from self._email_spoofing(domain)
        yield from self._subdomains_ct(domain)
        yield from self._exposed_emails(domain)

    # --- Enregistrement du domaine (RDAP public, pas de binaire requis) ------
    def _rdap(self, domain: str) -> Iterable[Finding]:
        resp = self.ctx.http.request(f"https://rdap.org/domain/{domain}")
        if resp.status != 200 or not resp.text:
            return
        try:
            data = json.loads(resp.text)
        except Exception:
            return
        registrar = ""
        for ent in data.get("entities", []) or []:
            roles = ent.get("roles") or []
            if "registrar" in roles:
                # vcard: ["vcard", [ ... ["fn", {}, "text", "NomRegistrar"] ... ]]
                try:
                    for item in ent.get("vcardArray", ["", []])[1]:
                        if item and item[0] == "fn":
                            registrar = item[3]
                            break
                except Exception:
                    pass
        created = expires = ""
        for ev in data.get("events", []) or []:
            action = ev.get("eventAction", "")
            if action == "registration":
                created = ev.get("eventDate", "")
            elif action in ("expiration", "expiry"):
                expires = ev.get("eventDate", "")
        ns = []
        for n in data.get("nameservers", []) or []:
            name = (n.get("ldhName") or "").lower()
            if name:
                ns.append(name)
        parts = []
        if registrar:
            parts.append(f"Registrar : {registrar}")
        if created:
            parts.append(f"créé {created[:10]}")
        if expires:
            parts.append(f"expire {expires[:10]}")
        if ns:
            parts.append("NS : " + ", ".join(ns[:4]))
        if parts:
            yield self.finding("Enregistrement du domaine (RDAP public)", Severity.INFO,
                               confidence="high", description=" · ".join(parts),
                               remediation="Information publique d'enregistrement. "
                                           "Vérifiez la date d'expiration et activez le "
                                           "verrou de transfert (registrar lock).")

    # --- Empreinte DNS -------------------------------------------------------
    def _dns(self, domain: str) -> Iterable[Finding]:
        mx = _dig([domain, "MX"])
        ns = _dig([domain, "NS"])
        txt = _dig([domain, "TXT"])
        if not (mx or ns or txt):
            return
        bits = []
        if mx:
            hosts = [m.split()[-1].rstrip(".") for m in mx if m.split()]
            bits.append("MX : " + ", ".join(hosts[:4]))
        if ns:
            bits.append("NS : " + ", ".join(n.rstrip(".") for n in ns[:4]))
        # TXT notables (hors SPF/DMARC, traités à part) : vérifications de services
        notable = [t for t in txt if "verification" in t.lower()
                   or t.lower().startswith("google-site")]
        if notable:
            bits.append(f"{len(notable)} enregistrement(s) TXT de vérification de service")
        if bits:
            yield self.finding("Empreinte DNS du domaine", Severity.INFO,
                               confidence="high", description=" · ".join(bits),
                               remediation="Reconnaissance d'infrastructure. Limitez les "
                                           "enregistrements TXT inutiles qui révèlent les "
                                           "services tiers utilisés.")

    # --- Anti-usurpation e-mail (SPF / DMARC) --------------------------------
    def _email_spoofing(self, domain: str) -> Iterable[Finding]:
        if shutil.which("dig") is None:
            return  # pas d'outil DNS : on saute proprement
        txt = _dig([domain, "TXT"])
        spf = next((t for t in txt if t.lower().startswith("v=spf1")), "")
        dmarc_txt = _dig([f"_dmarc.{domain}", "TXT"])
        dmarc = next((t for t in dmarc_txt if t.lower().startswith("v=dmarc1")), "")

        if not spf:
            yield self.finding("Aucun enregistrement SPF", Severity.MEDIUM,
                               confidence="high",
                               description="Le domaine n'a pas d'enregistrement SPF : "
                                           "n'importe qui peut envoyer des e-mails en se "
                                           "faisant passer pour ce domaine.",
                               cwe="CWE-290",
                               remediation="Publiez un enregistrement SPF (TXT v=spf1 …) "
                                           "listant vos serveurs d'envoi autorisés.")
        if not dmarc:
            yield self.finding("Aucun enregistrement DMARC", Severity.MEDIUM,
                               confidence="high",
                               description="Sans DMARC, l'usurpation du domaine par e-mail "
                                           "(phishing) n'est ni détectée ni bloquée.",
                               cwe="CWE-290",
                               remediation="Publiez _dmarc TXT (v=DMARC1; p=quarantine ou "
                                           "p=reject) après avoir validé SPF/DKIM.")
        elif re.search(r"p\s*=\s*none", dmarc, re.I):
            yield self.finding("DMARC en mode observation (p=none)", Severity.LOW,
                               confidence="high", evidence=dmarc[:200],
                               description="DMARC est présent mais en p=none : les e-mails "
                                           "usurpés ne sont pas bloqués.",
                               remediation="Passez progressivement à p=quarantine puis p=reject.")

    # --- Sous-domaines via Certificate Transparency (crt.sh, public) ---------
    def _subdomains_ct(self, domain: str) -> Iterable[Finding]:
        resp = self.ctx.http.request(f"https://crt.sh/?q=%25.{domain}&output=json")
        if resp.status != 200 or not resp.text:
            return
        names: set[str] = set()
        try:
            for row in json.loads(resp.text):
                for nm in str(row.get("name_value", "")).splitlines():
                    nm = nm.strip().lower().lstrip("*.")
                    if nm.endswith(domain) and "@" not in nm:
                        names.add(nm)
        except Exception:
            # JSON possiblement tronqué (max_body) : extraction par regex en secours
            for nm in re.findall(r"[a-z0-9_.\-]+\." + re.escape(domain), resp.text.lower()):
                names.add(nm.lstrip("*."))
        names.discard(domain)
        if not names:
            return
        sample = sorted(names)[:15]
        more = f" (+{len(names) - len(sample)} autres)" if len(names) > len(sample) else ""
        sev = Severity.LOW if len(names) >= 10 else Severity.INFO
        yield self.finding(f"{len(names)} sous-domaine(s) exposé(s) (Certificate Transparency)",
                           sev, confidence="high",
                           evidence=", ".join(sample) + more,
                           description="Sous-domaines révélés par les logs publics de "
                                       "certificats. Certains exposent des environnements "
                                       "internes (admin, test, préprod, vpn…).",
                           remediation="Passez en revue chaque sous-domaine : fermez ou "
                                       "protégez les environnements de test/admin exposés.")

    # --- Adresses e-mail exposées sur le site (domaine, masquées) ------------
    def _exposed_emails(self, domain: str) -> Iterable[Finding]:
        resp = self.ctx.http.request(self.ctx.target)
        if resp.status == 0 or not resp.text:
            return
        found = set(re.findall(r"[A-Za-z0-9._%+\-]+@" + re.escape(domain), resp.text))
        if not found:
            return
        masked = sorted({_mask_email(a) for a in found})[:10]
        yield self.finding(f"{len(found)} adresse(s) e-mail exposée(s) sur le site",
                           Severity.LOW, confidence="medium",
                           evidence=", ".join(masked),
                           description="Des adresses du domaine sont publiées en clair sur "
                                       "le site : cibles directes de phishing et de spam. "
                                       "(Adresses masquées ici, empreinte minimale.)",
                           remediation="Remplacez les adresses en clair par un formulaire "
                                       "de contact ou une protection anti-collecte.")
