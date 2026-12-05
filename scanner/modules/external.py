"""Connecteurs vers les outils externes (l'arsenal).

Chaque module :
  - déclare l'outil requis (requires_binary) ; s'il manque, le moteur l'ignore
    proprement avec la raison « outil non installé » ;
  - lance l'outil avec un délai maximal ;
  - transforme sa sortie en Finding normalisés.

Les parseurs sont défensifs : si la sortie est illisible, on émet un résumé
plutôt que de planter.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from typing import Iterable
from urllib.parse import urlparse

from ..models import Finding, Severity
from .base import Module, register


def _host(target: str) -> str:
    return urlparse(target if "://" in target else f"//{target}").hostname or target


def _run(cmd: list[str], timeout: int, input_: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          input=input_, check=False)


# --------------------------------------------------------------------------- #
# Reconnaissance / infrastructure
# --------------------------------------------------------------------------- #
@register
class Nmap(Module):
    test_id = "port_scan"
    covers = ["nmap_vuln"]
    requires_binary = "nmap"

    def run(self) -> Iterable[Finding]:
        host = _host(self.ctx.target)
        vuln = self.ctx.options.get("nmap_vuln", False)
        timeout = int(self.ctx.options.get("timeout", 600))
        cmd = ["nmap", "-Pn", "-T4", "--top-ports", "200", "-sV", "-oX", "-", host]
        if vuln:
            cmd = ["nmap", "-Pn", "-T4", "--script", "vuln", "-oX", "-", host]
        try:
            proc = _run(cmd, timeout)
        except subprocess.TimeoutExpired:
            return
        try:
            import defusedxml.ElementTree as ET  # type: ignore
        except ImportError:
            import xml.etree.ElementTree as ET  # nmap produit le XML, pas un tiers
        try:
            root = ET.fromstring(proc.stdout)
        except Exception:
            return
        for port in root.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            num = port.get("portid")
            name = svc.get("name") if svc is not None else "?"
            product = (svc.get("product", "") + " " + svc.get("version", "")).strip() if svc is not None else ""
            sev = Severity.INFO
            risky = {"ftp", "telnet", "rdp", "vnc", "mysql", "mongodb", "redis",
                     "postgresql", "smb", "microsoft-ds", "ms-sql-s"}
            if name in risky:
                sev = Severity.MEDIUM
            yield self.finding(f"Port ouvert {num}/{name}", sev, tool="nmap",
                               confidence="high",
                               evidence=f"{num}/{name} {product}".strip(),
                               remediation="Fermez ou filtrez les services non nécessaires.")
            if svc is not None and name in risky:
                yield self.finding(f"Service exposé : {name} sur {num}", sev,
                                   tool="nmap", confidence="high",
                                   evidence=f"{product}",
                                   remediation="Restreignez l'accès (pare-feu, VPN).")
        # scripts vuln
        for script in root.iter("script"):
            sid = script.get("id", "")
            out = (script.get("output") or "").strip()
            if "VULNERABLE" in out:
                yield self.finding(f"Nmap NSE : {sid}", Severity.HIGH, tool="nmap",
                                   confidence="medium", evidence=out[:500],
                                   remediation="Corrigez la vulnérabilité signalée par le script.")


@register
class WhatWeb(Module):
    test_id = "whatweb"
    requires_binary = "whatweb"

    def run(self) -> Iterable[Finding]:
        try:
            proc = _run(["whatweb", "--log-json=-", "--no-errors", self.ctx.target],
                        timeout=120)
        except subprocess.TimeoutExpired:
            return
        try:
            data = json.loads(proc.stdout.strip().splitlines()[0])
        except Exception:
            return
        plugins = data.get("plugins", {})
        techs = ", ".join(sorted(plugins.keys()))
        if techs:
            yield self.finding("Technologies (WhatWeb)", Severity.INFO, tool="whatweb",
                               confidence="high", evidence=techs[:800],
                               remediation="Reconnaissance : réduisez la divulgation de versions.")


@register
class Subfinder(Module):
    test_id = "subdomain_enum"
    requires_binary = "subfinder"

    def run(self) -> Iterable[Finding]:
        host = _host(self.ctx.target)
        try:
            proc = _run(["subfinder", "-d", host, "-silent"], timeout=180)
        except subprocess.TimeoutExpired:
            return
        subs = [l.strip() for l in proc.stdout.splitlines() if l.strip()]
        if subs:
            yield self.finding(f"Sous-domaines (subfinder) : {len(subs)}", Severity.INFO,
                               tool="subfinder", confidence="high",
                               evidence="\n".join(subs[:40]),
                               remediation="Vérifiez chaque sous-domaine exposé.")


# --------------------------------------------------------------------------- #
# TLS
# --------------------------------------------------------------------------- #
@register
class TestSsl(Module):
    test_id = "testssl"
    requires_binary = "testssl.sh"

    def run(self) -> Iterable[Finding]:
        with tempfile.NamedTemporaryFile("r", suffix=".json", delete=False) as tmp:
            path = tmp.name
        try:
            _run(["testssl.sh", "--quiet", "--jsonfile", path, self.ctx.target], timeout=600)
            with open(path) as fh:
                data = json.load(fh)
        except Exception:
            return
        finally:
            if os.path.exists(path):
                os.unlink(path)
        sev_map = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
                   "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
        for item in data if isinstance(data, list) else []:
            sev = sev_map.get(str(item.get("severity", "")).upper())
            if not sev:
                continue
            yield self.finding(f"TLS : {item.get('id','')}", sev, tool="testssl.sh",
                               confidence="high", evidence=str(item.get("finding", ""))[:400],
                               remediation="Corrigez la configuration TLS signalée.")


@register
class Sslyze(Module):
    test_id = "sslyze"
    requires_binary = "sslyze"

    def run(self) -> Iterable[Finding]:
        host = _host(self.ctx.target)
        with tempfile.NamedTemporaryFile("r", suffix=".json", delete=False) as tmp:
            path = tmp.name
        try:
            _run(["sslyze", f"--json_out={path}", host], timeout=300)
            with open(path) as fh:
                data = json.load(fh)
        except Exception:
            return
        finally:
            if os.path.exists(path):
                os.unlink(path)
        # sslyze signale surtout : protocoles faibles acceptés
        for res in data.get("server_scan_results", []):
            scan = res.get("scan_result", {})
            for proto in ("ssl_2_0_cipher_suites", "ssl_3_0_cipher_suites",
                          "tls_1_0_cipher_suites", "tls_1_1_cipher_suites"):
                r = scan.get(proto, {}).get("result", {})
                accepted = r.get("accepted_cipher_suites", [])
                if accepted:
                    yield self.finding(f"Protocole faible accepté : {proto}",
                                       Severity.MEDIUM, tool="sslyze", confidence="high",
                                       remediation="Désactivez ce protocole obsolète.")


# --------------------------------------------------------------------------- #
# CVE connues
# --------------------------------------------------------------------------- #
@register
class Nuclei(Module):
    test_id = "nuclei"
    requires_binary = "nuclei"

    SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
           "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}

    def run(self) -> Iterable[Finding]:
        sev = self.ctx.options.get("nuclei_severity", "critical,high,medium,low")
        rl = str(self.ctx.options.get("nuclei_rate", 150))
        timeout = int(self.ctx.options.get("timeout", 900))
        cmd = ["nuclei", "-u", self.ctx.target, "-jsonl", "-silent",
               "-severity", sev, "-rate-limit", rl, "-no-color"]
        try:
            proc = _run(cmd, timeout)
        except subprocess.TimeoutExpired:
            return
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                j = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = j.get("info", {})
            sv = self.SEV.get(str(info.get("severity", "info")).lower(), Severity.INFO)
            classif = info.get("classification", {}) or {}
            cves = classif.get("cve-id") or []
            cwes = classif.get("cwe-id") or []
            yield self.finding(info.get("name") or j.get("template-id", "nuclei"),
                               sv, tool="nuclei", confidence="high",
                               description=(info.get("description") or "")[:500],
                               evidence=j.get("matched-at", j.get("host", "")),
                               cve=(cves[0] if cves else ""),
                               cwe=(cwes[0].upper() if cwes else ""),
                               references=info.get("reference") or [],
                               remediation=(info.get("remediation") or
                                            "Mettez à jour / corrigez selon le modèle Nuclei."))


@register
class Nikto(Module):
    test_id = "nikto"
    requires_binary = "nikto"

    def run(self) -> Iterable[Finding]:
        with tempfile.NamedTemporaryFile("r", suffix=".json", delete=False) as tmp:
            path = tmp.name
        try:
            _run(["nikto", "-h", self.ctx.target, "-Format", "json", "-output", path,
                  "-maxtime", "600s", "-nointeractive"], timeout=700)
            with open(path) as fh:
                data = json.load(fh)
        except Exception:
            return
        finally:
            if os.path.exists(path):
                os.unlink(path)
        items = data.get("vulnerabilities", []) if isinstance(data, dict) else []
        for v in items:
            yield self.finding(f"Nikto : {v.get('id','')}", Severity.LOW, tool="nikto",
                               confidence="medium",
                               description=(v.get("msg") or "")[:400],
                               evidence=v.get("url", ""),
                               remediation="Vérifiez l'élément signalé par Nikto.")


@register
class WpScan(Module):
    test_id = "wpscan"
    requires_binary = "wpscan"

    def run(self) -> Iterable[Finding]:
        cmd = ["wpscan", "--url", self.ctx.target, "--format", "json", "--no-banner"]
        token = self.ctx.options.get("wpscan_token")
        if token:
            cmd += ["--api-token", token]
        try:
            proc = _run(cmd, timeout=600)
            data = json.loads(proc.stdout)
        except Exception:
            return
        for slug, info in (data.get("plugins") or {}).items():
            vulns = info.get("vulnerabilities") or []
            for v in vulns:
                yield self.finding(f"WordPress : extension vulnérable '{slug}'",
                                   Severity.HIGH, tool="wpscan", confidence="high",
                                   description=(v.get("title") or "")[:300],
                                   references=v.get("references", {}).get("url", []) if isinstance(v.get("references"), dict) else [],
                                   remediation=f"Mettez à jour ou retirez l'extension '{slug}'.")
        iv = (data.get("version") or {}).get("vulnerabilities") or []
        for v in iv:
            yield self.finding("WordPress : cœur vulnérable", Severity.HIGH,
                               tool="wpscan", confidence="high",
                               description=(v.get("title") or "")[:300],
                               remediation="Mettez à jour le cœur de WordPress.")


# --------------------------------------------------------------------------- #
# Injections / OWASP actif
# --------------------------------------------------------------------------- #
@register
class Wapiti(Module):
    """Couvre un large éventail d'injections actives en une passe."""
    test_id = "sqli"
    covers = ["xss", "ssrf", "xxe", "path_traversal", "header_injection",
              "template_injection", "command_injection", "open_redirect", "csrf"]
    requires_binary = "wapiti"

    SEV = {"4": Severity.CRITICAL, "3": Severity.HIGH, "2": Severity.MEDIUM,
           "1": Severity.LOW, "critical": Severity.CRITICAL, "high": Severity.HIGH,
           "medium": Severity.MEDIUM, "low": Severity.LOW}

    def run(self) -> Iterable[Finding]:
        with tempfile.NamedTemporaryFile("r", suffix=".json", delete=False) as tmp:
            path = tmp.name
        timeout = int(self.ctx.options.get("timeout", 900))
        try:
            _run(["wapiti", "-u", self.ctx.target, "-f", "json", "-o", path,
                  "--flush-session", "-v", "0"], timeout=timeout)
            with open(path) as fh:
                data = json.load(fh)
        except Exception:
            return
        finally:
            if os.path.exists(path):
                os.unlink(path)
        for category, items in (data.get("vulnerabilities") or {}).items():
            for it in items:
                lvl = str(it.get("level", "2"))
                sv = self.SEV.get(lvl, Severity.MEDIUM)
                yield self.finding(f"{category}", sv, tool="wapiti", confidence="medium",
                                   description=(it.get("info") or "")[:400],
                                   evidence=(it.get("http_request") or "")[:400],
                                   cwe=self._cwe(category),
                                   remediation="Corrigez l'injection selon la catégorie OWASP.")

    @staticmethod
    def _cwe(cat: str) -> str:
        c = cat.lower()
        if "sql" in c:
            return "CWE-89"
        if "cross site scripting" in c or "xss" in c:
            return "CWE-79"
        if "command" in c:
            return "CWE-78"
        if "path" in c or "file" in c:
            return "CWE-22"
        if "ssrf" in c:
            return "CWE-918"
        return ""


@register
class Dalfox(Module):
    test_id = "xss_deep"
    requires_binary = "dalfox"

    def run(self) -> Iterable[Finding]:
        try:
            proc = _run(["dalfox", "url", self.ctx.target, "--format", "json",
                         "--silence", "--no-color"], timeout=600)
            data = json.loads(proc.stdout or "[]")
        except Exception:
            return
        for v in data if isinstance(data, list) else []:
            yield self.finding("XSS confirmé (dalfox)", Severity.HIGH, tool="dalfox",
                               confidence="high", cwe="CWE-79",
                               evidence=str(v.get("data", v))[:400],
                               remediation="Échappez/encadrez toute sortie reflétée.")


@register
class SqlmapConfirm(Module):
    test_id = "sqli_confirm"
    requires_binary = "sqlmap"

    def run(self) -> Iterable[Finding]:
        # Agressif : confirmation d'une injection SQL. Niveaux bas par défaut.
        outdir = tempfile.mkdtemp(prefix="sqlmap_")
        level = str(self.ctx.options.get("sqlmap_level", 1))
        risk = str(self.ctx.options.get("sqlmap_risk", 1))
        try:
            proc = _run(["sqlmap", "-u", self.ctx.target, "--batch", "--level", level,
                         "--risk", risk, f"--output-dir={outdir}", "--flush-session"],
                        timeout=int(self.ctx.options.get("timeout", 900)))
        except subprocess.TimeoutExpired:
            return
        finally:
            shutil.rmtree(outdir, ignore_errors=True)
        out = proc.stdout
        if re.search(r"is vulnerable|parameter .* is vulnerable|sqlmap identified", out, re.I):
            m = re.findall(r"Parameter: .*|Type: .*|Title: .*", out)
            yield self.finding("Injection SQL confirmée (sqlmap)", Severity.CRITICAL,
                               tool="sqlmap", confidence="high", cwe="CWE-89",
                               evidence="\n".join(m[:10])[:600],
                               remediation="Requêtes paramétrées obligatoires ; ne "
                                           "concaténez jamais d'entrée dans du SQL.")


@register
class Commix(Module):
    test_id = "command_injection_deep"
    requires_binary = "commix"

    def run(self) -> Iterable[Finding]:
        try:
            proc = _run(["commix", "--url", self.ctx.target, "--batch"],
                        timeout=int(self.ctx.options.get("timeout", 600)))
        except subprocess.TimeoutExpired:
            return
        if re.search(r"is vulnerable|command injection", proc.stdout, re.I):
            yield self.finding("Injection de commandes confirmée (commix)",
                               Severity.CRITICAL, tool="commix", confidence="high",
                               cwe="CWE-78", evidence=proc.stdout[-600:],
                               remediation="N'exécutez jamais d'entrée en shell ; "
                                           "listez blanc et échappez.")


# --------------------------------------------------------------------------- #
# Découverte / fuzzing
# --------------------------------------------------------------------------- #
@register
class Ffuf(Module):
    test_id = "dir_bruteforce"
    covers = ["subdomain_bruteforce"]
    requires_binary = "ffuf"

    def run(self) -> Iterable[Finding]:
        wordlist = self.ctx.options.get("wordlist") or self._default_wordlist()
        if not wordlist or not os.path.exists(wordlist):
            return
        with tempfile.NamedTemporaryFile("r", suffix=".json", delete=False) as tmp:
            path = tmp.name
        rate = str(self.ctx.options.get("ffuf_rate", 40))
        try:
            _run(["ffuf", "-u", f"{self.ctx.target}/FUZZ", "-w", wordlist,
                  "-mc", "200,204,301,302,307,401,403", "-rate", rate,
                  "-of", "json", "-o", path, "-s"],
                 timeout=int(self.ctx.options.get("timeout", 600)))
            with open(path) as fh:
                data = json.load(fh)
        except Exception:
            return
        finally:
            if os.path.exists(path):
                os.unlink(path)
        for r in data.get("results", []):
            yield self.finding(f"Ressource découverte : /{r.get('input',{}).get('FUZZ','')}",
                               Severity.INFO, tool="ffuf", confidence="high",
                               evidence=f"{r.get('url')} [{r.get('status')}]",
                               remediation="Vérifiez que cette ressource doit être publique.")

    @staticmethod
    def _default_wordlist() -> str | None:
        for p in ("/usr/share/wordlists/dirb/common.txt",
                  "/usr/share/seclists/Discovery/Web-Content/common.txt",
                  "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt"):
            if os.path.exists(p):
                return p
        return None


# --------------------------------------------------------------------------- #
# Brute-force (agressif) — Hydra
# --------------------------------------------------------------------------- #
@register
class Hydra(Module):
    """Brute-force d'authentification. AGRESSIF : n'entre dans un scan que si le
    compte a le droit 'agressif' ET la cible est vérifiée (géré par le moteur).
    Exige des listes et un service explicites, avec un plafond de tentatives."""
    test_id = "service_bruteforce"
    covers = ["login_bruteforce", "ssh_bruteforce", "ftp_bruteforce"]
    requires_binary = "hydra"

    def run(self) -> Iterable[Finding]:
        opt = self.ctx.options
        service = opt.get("bruteforce_service")   # ssh | ftp | http-post-form | ...
        userlist = opt.get("userlist")
        passlist = opt.get("passlist")
        if not (service and userlist and passlist):
            # pas de config -> rien (le moteur le notera comme ignoré)
            return
        if not (os.path.exists(userlist) and os.path.exists(passlist)):
            return
        host = _host(self.ctx.target)
        cap = str(opt.get("bruteforce_tasks", 4))   # parallélisme limité
        cmd = ["hydra", "-L", userlist, "-P", passlist, "-t", cap, "-f",
               "-o", "/dev/stdout", host, service]
        if service in ("http-post-form", "http-get-form") and opt.get("bruteforce_form"):
            cmd = ["hydra", "-L", userlist, "-P", passlist, "-t", cap, "-f",
                   host, service, opt["bruteforce_form"]]
        try:
            proc = _run(cmd, timeout=int(opt.get("timeout", 600)))
        except subprocess.TimeoutExpired:
            return
        for m in re.finditer(r"login:\s*(\S+)\s+password:\s*(\S+)", proc.stdout):
            user, pwd = m.group(1), m.group(2)
            masked = pwd[:2] + "…" if len(pwd) > 2 else "…"
            yield self.finding(f"Identifiants faibles trouvés ({service})",
                               Severity.CRITICAL, tool="hydra", confidence="high",
                               cwe="CWE-307",
                               evidence=f"login={user} password={masked}",
                               remediation="Mots de passe forts, limitation des "
                                           "tentatives, MFA, verrouillage de compte.")
