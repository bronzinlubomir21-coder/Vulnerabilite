# GangScan — plateforme de détection de vulnérabilités

Service d'abonnement qui permet à des clients de **tester la sécurité de leurs
propres sites** (et uniquement de ceux-là). Un moteur de scan, une application web
(espace client + espace admin), et un déploiement Docker.

## Principe de sécurité (ce qui rend le service légal)

1. **Un client ne scanne que des domaines autorisés.** Seul l'admin ajoute les
   domaines à un compte, sur preuve de propriété ou autorisation écrite.
2. **Jamais une IP interne/réservée** (protection SSRF), même en mode « confiance ».
3. **Droits par compte** : l'admin ouvre/ferme chaque catégorie de tests, et le
   brute-force exige un droit explicite.
4. **Coupe-circuit** : suspension immédiate d'un compte en cas d'abus.
5. **Journalisation** de qui scanne quoi et quand.

## Architecture

```
Navigateur ──HTTPS(Caddy)──> app (FastAPI) ──> moteur (scanner/)
                                   │
                                   └──> PostgreSQL (comptes, cibles, scans)
   scans exécutés en arrière-plan (ThreadPool), isolés par compte
```

- `scanner/` : moteur autonome (autorisation, registre de cibles, catalogue de
  tests, profils, 29 modules, orchestrateur, rapport, CLI).
- `app/` : application web (auth, espace client, espace admin).
- `site/` : vitrine + pages légales.
- `Dockerfile`, `docker-compose.yml`, `Caddyfile` : déploiement.

## Tests disponibles (profils)

| Profil | Contenu | Intensité |
|---|---|---|
| rapide | passif : en-têtes, TLS, cookies, CORS, reconnaissance, fichiers sensibles | faible |
| standard | + tests actifs : injections, traversée, redirections, méthodes HTTP, CVE | moyenne |
| complet | standard approfondi (plus de modèles, listes plus grandes) | élevée |
| agressif | + brute-force (login/SSH/FTP), fuzzing lourd, sqlmap | forte (droit requis) |

Outils intégrés : tests maison en Python. Outils externes pilotés s'ils sont
installés : nmap, nuclei, nikto, wapiti, ffuf, sqlmap, hydra, whatweb, testssl,
sslyze, wpscan, subfinder, dalfox, commix.

## Lancer en local (sans Docker)

```bash
pip install -r requirements.txt
export ADMIN_EMAIL=admin@local ADMIN_PASSWORD=admin12345 SECRET_KEY=$(openssl rand -hex 32)
uvicorn app.main:app --reload
# http://127.0.0.1:8000
```

## Utiliser le moteur en ligne de commande

```bash
# vérifier la propriété puis scanner
python -m scanner.cli scan https://monsite.fr --client moi --verify --secret CLE

# scanner sous autorisation écrite, rapport HTML
python -m scanner.cli scan https://monsite.fr --client moi \
    --authorized "contrat #2026-012" --profile complet --out rapport.html
```

## Déploiement

Voir **DEPLOY.md** (déploiement manuel sur le VPS Hostinger via le terminal hPanel).

## Reste à faire

- [ ] **Paiement Stripe** (abonnements) — dépendance présente, à câbler.
- [ ] **Vérification client** consentie (KYC anti-fraude) — modèle de données prêt
      (`ConsentRecord`), interface à finir.
- [ ] Mettre les **vrais tarifs** et les infos d'entreprise dans les pages légales.
- [ ] File d'attente **RQ/Redis** si gros volume (actuellement ThreadPool).
- [ ] Ajouter les outils lourds (ZAP, wpscan, testssl…) au Dockerfile si besoin.

## Avertissement

Outil réservé aux cibles dont l'utilisateur est propriétaire ou pour lesquelles il
détient une autorisation écrite. Un diagnostic automatique ne détecte pas toutes les
failles et peut produire des faux positifs. Faire relire les pages légales par un
juriste avant mise en production.
