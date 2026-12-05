"""Criblage d'une personne contre des listes de sanctions PUBLIQUES.

Sources publiques officielles, téléchargées et mises en cache sur le serveur :
  - OFAC SDN (US Treasury) — sdn.csv
  - ONU, liste consolidée — consolidated.xml

Principes (légal + RGPD) :
  - Finalité unique : anti-fraude. On compare un nom/prénom à des listes
    officielles ; on ne « cherche pas tout sur la personne ».
  - Appariement conservateur (les deux termes du nom doivent apparaître, ou
    quasi-exact) pour limiter les homonymes. CHAQUE correspondance est une
    simple possibilité, relue par un humain qui décide.
  - Aucune donnée sensible n'est collectée ni stockée.
  - Le consentement / l'information de la personne est géré côté application
    (ConsentRecord) AVANT tout criblage.

Ce module est « pur » (aucune dépendance web) et testable seul.
"""
from __future__ import annotations

import csv
import difflib
import io
import os
import ssl
import time
import unicodedata
import urllib.request

try:  # parseur XML durci (XXE / billion-laughs) ; repli stdlib hors prod
    from defusedxml.ElementTree import fromstring as _xml_fromstring
except Exception:  # pragma: no cover
    from xml.etree.ElementTree import fromstring as _xml_fromstring

CACHE_DIR = os.environ.get("SANCTIONS_CACHE", "/tmp/sanctions_cache")
CACHE_TTL = 24 * 3600  # 24 h

OFAC_SDN_URL = "https://www.treasury.gov/ofac/downloads/sdn.csv"
UN_LIST_URL = "https://scsanctions.un.org/resources/xml/en/consolidated.xml"
_UA = "GangScan-AML/0.1 (+authorized anti-fraud screening)"


def _normalize(s: str) -> str:
    """Minuscule, sans accents, ponctuation -> espaces, espaces compressés."""
    s = unicodedata.normalize("NFKD", s or "")
    s = "".join(c for c in s if not unicodedata.combining(c))
    s = s.lower()
    s = "".join(c if (c.isalnum() or c.isspace()) else " " for c in s)
    return " ".join(s.split())


def _download(url: str, dest: str) -> bytes:
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    with urllib.request.urlopen(req, timeout=30, context=ctx) as r:  # noqa: S310
        data = r.read()
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, dest)
    return data


def _cached(url: str, name: str) -> bytes:
    """Renvoie le contenu, depuis le cache si frais, sinon le (re)télécharge.
    En cas d'échec réseau, réutilise un cache même périmé s'il existe."""
    dest = os.path.join(CACHE_DIR, name)
    if os.path.exists(dest) and (time.time() - os.path.getmtime(dest)) < CACHE_TTL:
        with open(dest, "rb") as f:
            return f.read()
    try:
        return _download(url, dest)
    except Exception:
        if os.path.exists(dest):
            with open(dest, "rb") as f:
                return f.read()
        raise


# --- Parsers : renvoient des tuples (nom_complet, source, programme) --------
def _iter_ofac() -> list[tuple[str, str, str]]:
    raw = _cached(OFAC_SDN_URL, "ofac_sdn.csv")
    text = raw.decode("latin-1", "replace")
    out: list[tuple[str, str, str]] = []
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if len(row) < 4:
            continue
        name, sdn_type, program = row[1].strip(), row[2].strip().lower(), row[3].strip()
        if sdn_type != "individual":
            continue
        if not name or name == "-0-":
            continue
        out.append((name, "OFAC SDN", program or "OFAC"))
    return out


def _iter_un() -> list[tuple[str, str, str]]:
    raw = _cached(UN_LIST_URL, "un_consolidated.xml")
    out: list[tuple[str, str, str]] = []
    try:
        root = _xml_fromstring(raw)
    except Exception:
        return out
    for ind in root.iter("INDIVIDUAL"):
        parts = []
        for tag in ("FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME"):
            el = ind.find(tag)
            if el is not None and (el.text or "").strip():
                parts.append(el.text.strip())
        name = " ".join(parts)
        if not name:
            continue
        lt = ind.find("UN_LIST_TYPE")
        program = (lt.text.strip() if lt is not None and lt.text else "ONU")
        out.append((name, "ONU", program))
    return out


def _all_individuals() -> list[tuple[str, str, str]]:
    people: list[tuple[str, str, str]] = []
    for loader in (_iter_ofac, _iter_un):
        try:
            people.extend(loader())
        except Exception:
            # une source indisponible ne doit pas bloquer l'autre
            pass
    return people


def screen_person(nom: str, prenom: str = "", dob: str = "",
                  country: str = "", threshold: float = 0.92) -> dict:
    """Crible 'prenom nom' contre les listes. Renvoie un dict sérialisable :
    {matches: [...], count, sources, sources_ok}. matches triés par score."""
    query = _normalize(f"{prenom} {nom}")
    q_tokens = set(query.split())
    people = _all_individuals()
    sources_ok = sorted({src for _, src, _ in people})

    matches: list[dict] = []
    if query and people:
        need = min(2, len(q_tokens))  # pour 'prenom nom' -> exiger les 2
        for name, source, program in people:
            n = _normalize(name)
            if not n:
                continue
            n_tokens = set(n.split())
            shared = q_tokens & n_tokens
            strong = len(shared) >= need and need > 0
            ratio = difflib.SequenceMatcher(None, query, n).ratio()
            if strong:
                score = 90 + min(9, len(shared) - need)
            elif ratio >= threshold:
                score = round(ratio * 100)
            else:
                continue
            matches.append({"name": name, "source": source,
                            "program": program, "score": int(score)})

    # dédoublonne (même nom+source) en gardant le meilleur score
    best: dict[tuple, dict] = {}
    for m in matches:
        k = (m["name"].lower(), m["source"])
        if k not in best or m["score"] > best[k]["score"]:
            best[k] = m
    matches = sorted(best.values(), key=lambda m: -m["score"])[:50]

    return {
        "query": f"{prenom} {nom}".strip(),
        "dob": dob, "country": country,
        "matches": matches,
        "count": len(matches),
        "sources": ["OFAC SDN", "ONU"],
        "sources_ok": sources_ok,
        "checked_at": time.time(),
    }
