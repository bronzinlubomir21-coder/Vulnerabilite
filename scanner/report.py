"""Rendu des résultats : console, JSON, HTML."""
from __future__ import annotations

import html
import json
import time

from .models import ScanResult, Severity

SEV_COLOR = {
    "Critical": "#ff5c70", "High": "#ff8f5c", "Medium": "#ffb020",
    "Low": "#4da3ff", "Info": "#93a0b8",
}
GRADE_COLOR = {"A": "#3ddc97", "B": "#7bd88f", "C": "#ffb020",
               "D": "#ff8f5c", "E": "#ff6b57", "F": "#ff5c70"}


def render_json(result: ScanResult, indent: int = 2) -> str:
    return json.dumps(result.to_dict(), ensure_ascii=False, indent=indent)


def render_console(result: ScanResult) -> str:
    c = result.counts()
    lines = []
    lines.append("=" * 64)
    lines.append(f" VulnScan — {result.target}")
    lines.append(f" Profil: {result.profile}   Note: {result.grade()}   "
                 f"Durée: {result.duration():.0f}s")
    lines.append("=" * 64)
    lines.append(f" Critique:{c['Critical']}  Élevé:{c['High']}  Moyen:{c['Medium']}  "
                 f"Faible:{c['Low']}  Info:{c['Info']}")
    lines.append(f" Modules exécutés: {len(result.modules_run)}   "
                 f"ignorés: {len(result.modules_skipped)}")
    lines.append("-" * 64)
    for f in result.findings:
        lines.append(f"[{f.severity.label.upper():8}] {f.title}")
        lines.append(f"           cible: {f.target}  outil: {f.tool}"
                     + (f"  {f.cve}" if f.cve else "") + (f"  {f.cwe}" if f.cwe else ""))
        if f.evidence:
            ev = f.evidence.replace("\n", " ")[:120]
            lines.append(f"           preuve: {ev}")
    if not result.findings:
        lines.append(" Aucune faille détectée par les modules exécutés.")
    if result.modules_skipped:
        lines.append("-" * 64)
        lines.append(" Modules ignorés :")
        for mod, why in result.modules_skipped.items():
            lines.append(f"   - {mod}: {why}")
    if result.errors:
        lines.append("-" * 64)
        lines.append(" Erreurs :")
        for e in result.errors:
            lines.append(f"   - {e}")
    lines.append("=" * 64)
    return "\n".join(lines)


def render_html(result: ScanResult) -> str:
    c = result.counts()
    grade = result.grade()
    rows = []
    for f in result.findings:
        col = SEV_COLOR.get(f.severity.label, "#93a0b8")
        refs = "".join(
            f'<a href="{html.escape(r)}">{html.escape(r[:60])}</a><br>'
            for r in (f.references or [])[:4])
        rows.append(f"""
        <tr>
          <td><span class="sev" style="background:{col}">{f.severity.label}</span></td>
          <td><b>{html.escape(f.title)}</b>
              {'<div class="meta">'+html.escape(f.cve)+' '+html.escape(f.cwe)+'</div>' if (f.cve or f.cwe) else ''}
              {'<div class="desc">'+html.escape(f.description[:300])+'</div>' if f.description else ''}
          </td>
          <td class="mono">{html.escape(f.tool)}</td>
          <td class="mono small">{html.escape(f.evidence[:200])}</td>
          <td class="small">{html.escape(f.remediation[:220])}{('<br>'+refs) if refs else ''}</td>
        </tr>""")

    skipped = "".join(
        f"<li><b>{html.escape(m)}</b> — {html.escape(w)}</li>"
        for m, w in result.modules_skipped.items())
    errors = "".join(f"<li>{html.escape(e)}</li>" for e in result.errors)
    gcol = GRADE_COLOR.get(grade, "#93a0b8")
    date = time.strftime("%Y-%m-%d %H:%M", time.localtime(result.started_at))

    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport VulnScan — {html.escape(result.target)}</title>
<style>
 body{{margin:0;font-family:system-ui,Segoe UI,Roboto,sans-serif;background:#0b0f17;color:#e6ebf5;line-height:1.5}}
 .wrap{{max-width:1100px;margin:0 auto;padding:24px}}
 h1{{font-size:24px;margin:0 0 4px}} .mut{{color:#93a0b8}}
 .top{{display:flex;gap:24px;align-items:center;flex-wrap:wrap;margin:18px 0 8px}}
 .grade{{width:88px;height:88px;border-radius:16px;display:flex;align-items:center;justify-content:center;
         font-size:46px;font-weight:800;color:#04120b;background:{gcol}}}
 .counts{{display:flex;gap:10px;flex-wrap:wrap}}
 .pill{{padding:8px 14px;border-radius:10px;background:#121826;border:1px solid #1e2941;font-weight:600}}
 table{{width:100%;border-collapse:collapse;margin-top:18px;font-size:14px}}
 th,td{{border-bottom:1px solid #1e2941;padding:10px;text-align:left;vertical-align:top}}
 th{{color:#93a0b8;font-weight:600;font-size:12px;text-transform:uppercase}}
 .sev{{padding:3px 9px;border-radius:999px;color:#04120b;font-weight:700;font-size:12px;white-space:nowrap}}
 .meta{{color:#93a0b8;font-size:12px;margin-top:3px}} .desc{{color:#b7c2d6;font-size:13px;margin-top:4px}}
 .mono{{font-family:ui-monospace,Menlo,monospace}} .small{{font-size:12px;color:#b7c2d6}}
 a{{color:#4da3ff}} .box{{background:#121826;border:1px solid #1e2941;border-radius:12px;padding:16px;margin-top:20px}}
 footer{{color:#6c6c76;font-size:12px;margin-top:30px}}
</style></head><body><div class="wrap">
 <h1>Rapport de vulnérabilités</h1>
 <div class="mut">{html.escape(result.target)} · profil <b>{html.escape(result.profile)}</b> · {date} · {result.duration():.0f}s</div>
 <div class="top">
   <div class="grade">{grade}</div>
   <div class="counts">
     <span class="pill" style="color:{SEV_COLOR['Critical']}">Critique {c['Critical']}</span>
     <span class="pill" style="color:{SEV_COLOR['High']}">Élevé {c['High']}</span>
     <span class="pill" style="color:{SEV_COLOR['Medium']}">Moyen {c['Medium']}</span>
     <span class="pill" style="color:{SEV_COLOR['Low']}">Faible {c['Low']}</span>
     <span class="pill" style="color:{SEV_COLOR['Info']}">Info {c['Info']}</span>
   </div>
 </div>
 <table>
  <tr><th>Gravité</th><th>Faille</th><th>Outil</th><th>Preuve</th><th>Correction</th></tr>
  {''.join(rows) if rows else '<tr><td colspan=5 class=mut>Aucune faille détectée par les modules exécutés.</td></tr>'}
 </table>
 {f'<div class="box"><b>Modules ignorés</b><ul class="small">{skipped}</ul></div>' if skipped else ''}
 {f'<div class="box"><b>Erreurs</b><ul class="small">{errors}</ul></div>' if errors else ''}
 <div class="box small mut">Diagnostic automatique : ne détecte pas toutes les failles
   (logique métier, contrôle d'accès fin) et peut produire des faux positifs à vérifier.</div>
 <footer>Généré par VulnScan — cible autorisée uniquement.</footer>
</div></body></html>"""
