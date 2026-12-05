"""Modèles de données partagés par tout le moteur."""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field, asdict
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Gravité d'une faille. L'ordre numérique sert au tri (CRITICAL en premier)."""
    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1

    @property
    def label(self) -> str:
        return self.name.capitalize()

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        table = {
            "critical": cls.CRITICAL,
            "high": cls.HIGH,
            "medium": cls.MEDIUM,
            "moderate": cls.MEDIUM,
            "low": cls.LOW,
            "info": cls.INFO,
            "informational": cls.INFO,
            "unknown": cls.INFO,
        }
        return table.get((value or "").strip().lower(), cls.INFO)


@dataclass
class Finding:
    """Une vulnérabilité ou observation, normalisée quel que soit l'outil source."""
    title: str
    severity: Severity
    tool: str                      # module/outil qui l'a trouvée
    target: str                    # URL ou hôte concerné
    description: str = ""
    evidence: str = ""             # preuve (requête/réponse, extrait)
    remediation: str = ""          # comment corriger
    cwe: str = ""                  # ex. CWE-79
    cve: str = ""                  # ex. CVE-2021-44228
    references: list[str] = field(default_factory=list)
    confidence: str = "medium"     # low | medium | high — un scanner se trompe
    raw: dict[str, Any] = field(default_factory=dict)

    def fingerprint(self) -> str:
        """Empreinte pour dédupliquer : deux outils trouvent souvent la même faille."""
        key = f"{self.title.lower()}|{self.target.lower()}|{self.cwe}|{self.cve}"
        return hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.label
        return d


@dataclass
class ScanResult:
    target: str
    profile: str
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    findings: list[Finding] = field(default_factory=list)
    modules_run: list[str] = field(default_factory=list)
    modules_skipped: dict[str, str] = field(default_factory=dict)  # module -> raison
    errors: list[str] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def dedup(self) -> None:
        """Supprime les doublons en gardant la meilleure confiance."""
        order = {"high": 3, "medium": 2, "low": 1}
        best: dict[str, Finding] = {}
        for f in self.findings:
            fp = f.fingerprint()
            keep = best.get(fp)
            if keep is None or order.get(f.confidence, 0) > order.get(keep.confidence, 0):
                # fusionne la liste des outils qui l'ont vue
                if keep is not None:
                    tools = set(filter(None, [keep.tool, f.tool]))
                    f.tool = ", ".join(sorted(tools))
                best[fp] = f
            else:
                tools = set(filter(None, [keep.tool, f.tool]))
                keep.tool = ", ".join(sorted(tools))
        self.findings = list(best.values())

    def sort(self) -> None:
        self.findings.sort(key=lambda f: (-int(f.severity), f.title.lower()))

    def counts(self) -> dict[str, int]:
        out = {s.label: 0 for s in Severity}
        for f in self.findings:
            out[f.severity.label] += 1
        return out

    def grade(self) -> str:
        """Note globale A..F à partir de la pire gravité trouvée."""
        c = self.counts()
        if c["Critical"]:
            return "F"
        if c["High"] >= 3:
            return "E"
        if c["High"]:
            return "D"
        if c["Medium"] >= 3:
            return "C"
        if c["Medium"] or c["Low"] >= 5:
            return "B"
        return "A"

    def duration(self) -> float:
        return (self.finished_at or time.time()) - self.started_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "profile": self.profile,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_sec": round(self.duration(), 1),
            "grade": self.grade(),
            "counts": self.counts(),
            "modules_run": self.modules_run,
            "modules_skipped": self.modules_skipped,
            "errors": self.errors,
            "findings": [f.to_dict() for f in self.findings],
        }
