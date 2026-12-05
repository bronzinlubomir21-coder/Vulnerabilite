"""Ligne de commande VulnScan.

Exemples :
  # vérifier la propriété puis scanner
  python -m scanner.cli scan https://exemple.fr --client moi --verify --secret CLE

  # scanner sous autorisation écrite (contrat/mission)
  python -m scanner.cli scan https://exemple.fr --client moi \\
      --authorized "contrat #2026-012" --profile complet --out rapport.html

Aucun scan ne part sans autorisation de la cible.
"""
from __future__ import annotations

import argparse
import sys

from .catalog import Account, Entitlements, PROFILES
from .authorization import AuthorizationStore, issue_token, verify_ownership, AuthorizationError
from .scope import TargetRegistry, ScopeError
from .engine import Engine, EngineError
from . import report as report_mod


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="vulnscan", description="Scanner de vulnérabilités (cibles autorisées).")
    sub = p.add_subparsers(dest="cmd", required=True)

    pt = sub.add_parser("token", help="Afficher le jeton de vérification de propriété")
    pt.add_argument("target")
    pt.add_argument("--secret", required=True, help="Secret serveur (identique à la vérif)")

    ps = sub.add_parser("scan", help="Lancer un scan")
    ps.add_argument("target")
    ps.add_argument("--client", default="cli", help="Identifiant client (journal)")
    ps.add_argument("--profile", default="standard", choices=list(PROFILES))
    ps.add_argument("--plan", default="agence", help="Forfait (droits) : gratuit|pro|agence")
    group = ps.add_mutually_exclusive_group(required=True)
    group.add_argument("--verify", action="store_true",
                       help="Vérifier la propriété (DNS/fichier) avant de scanner")
    group.add_argument("--authorized", metavar="REF",
                       help="Autorisation écrite (contrat/mission) : référence obligatoire")
    ps.add_argument("--secret", help="Secret serveur (avec --verify)")
    ps.add_argument("--format", choices=["console", "json", "html"], default="console")
    ps.add_argument("--out", help="Fichier de sortie (sinon stdout)")
    ps.add_argument("--rate", type=float, help="Requêtes/seconde (override profil)")

    args = p.parse_args(argv)

    if args.cmd == "token":
        info = issue_token(args.target, args.secret)
        print(f"Hôte   : {info['host']}")
        print(f"Jeton  : {info['token']}")
        print(info["dns"])
        print(info["file"])
        return 0

    # --- scan ---
    store = AuthorizationStore()
    registry = TargetRegistry()
    try:
        if args.verify:
            if not args.secret:
                print("--verify exige --secret", file=sys.stderr)
                return 2
            grant = verify_ownership(args.target, args.secret, who=args.client, store=store)
            registry.admin_add_verified(args.client, args.target, added_by=args.client)
            print(f"Propriété vérifiée ({grant.method}).", file=sys.stderr)
        else:
            registry.admin_add_written(args.client, args.target,
                                       added_by=args.client, reference=args.authorized)
            print(f"Autorisation écrite enregistrée : {args.authorized}", file=sys.stderr)
    except (AuthorizationError, ScopeError) as exc:
        print(f"Autorisation refusée : {exc}", file=sys.stderr)
        return 1

    account = Account.create(args.client, args.plan if args.plan in ("gratuit", "pro", "agence") else "agence")
    if args.plan == "agence":
        account.entitlements = Entitlements.unrestricted()

    options = {}
    if args.rate:
        options["rate"] = args.rate

    engine = Engine(registry, store)
    try:
        result = engine.scan(account, args.target, args.profile, who=args.client, options=options)
    except EngineError as exc:
        print(f"Scan impossible : {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        out = report_mod.render_json(result)
    elif args.format == "html":
        out = report_mod.render_html(result)
    else:
        out = report_mod.render_console(result)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(out)
        print(f"Rapport écrit : {args.out}  (note {result.grade()}, "
              f"{len(result.findings)} findings)", file=sys.stderr)
    else:
        print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
