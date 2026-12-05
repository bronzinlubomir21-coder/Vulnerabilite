# Déploiement manuel sur le VPS Hostinger

Tu déploies toi-même via le **terminal navigateur** de hPanel
(VPS → `gang.nairobi` → Terminal) ou en SSH. Le domaine `gangnairobi.tech`
pointe déjà vers le VPS ; Caddy obtient le certificat HTTPS tout seul.

> ⚠️ Avant de commencer : le VPS a 8 Go de RAM, c'est suffisant. Le build télécharge
> les outils de scan (nmap, nuclei, ffuf…), compte quelques minutes.

---

## 1. Vérifier / libérer les ports 80 et 443

L'ancien site « Espace privé » occupe sûrement ces ports. Regarde ce qui tourne :

```bash
docker ps
ss -tlnp | grep -E ':80|:443'
```

- Si l'ancien site tourne en **Docker**, arrête-le :
  ```bash
  docker stop <nom_ou_id>   # répète pour chaque conteneur de l'ancien site
  ```
- S'il tourne via **nginx/apache système** :
  ```bash
  systemctl stop nginx 2>/dev/null; systemctl disable nginx 2>/dev/null
  systemctl stop apache2 2>/dev/null; systemctl disable apache2 2>/dev/null
  ```

(Tu as déjà ta sauvegarde de l'ancien site, donc rien à exporter de plus.)

---

## 2. Mettre le code sur le VPS

**Option A — téléverser l'archive** `gangscan.zip` dans hPanel (gestionnaire de
fichiers du VPS) puis :

```bash
cd /opt && unzip ~/gangscan.zip -d gangscan && cd gangscan
```

**Option B — Git** (si tu pousses le projet sur un dépôt) :

```bash
cd /opt && git clone <url_du_depot> gangscan && cd gangscan
```

---

## 3. Configurer les secrets

```bash
cp .env.example .env
# génère deux secrets forts :
echo "SECRET_KEY=$(openssl rand -hex 32)"      # copie dans .env
echo "OWNERSHIP_SECRET=$(openssl rand -hex 32)" # copie dans .env
nano .env   # règle DOMAIN, POSTGRES_PASSWORD, ADMIN_EMAIL, ADMIN_PASSWORD
```

---

## 4. Lancer

```bash
docker compose up -d --build
docker compose logs -f caddy   # vérifie l'obtention du certificat HTTPS
```

Patiente ~1 min (build + certificat). Puis ouvre **https://gangnairobi.tech**.

- Connexion admin avec `ADMIN_EMAIL` / `ADMIN_PASSWORD` du `.env`.
- Crée un client, ajoute-lui un domaine autorisé, règle ses droits, et il peut scanner.

---

## 5. Commandes utiles

```bash
docker compose ps                 # état
docker compose logs -f web        # logs de l'application
docker compose restart web        # redémarrer l'app
docker compose down               # tout arrêter (garde les données)
docker compose up -d --build      # redéployer après une mise à jour du code
```

Les données (comptes, scans) sont dans le volume Docker `dbdata` et survivent aux
redéploiements.

---

## Notes importantes

- **Conditions Hostinger** : confirme auprès du support que faire tourner un service
  de test de sécurité depuis le VPS est autorisé, pour éviter une suspension.
- **Outils lourds non inclus par défaut** : OWASP ZAP, testssl.sh, sslyze, wpscan,
  subfinder, dalfox, commix. Le moteur les utilise s'ils sont présents, sinon il les
  ignore proprement. Tu peux les ajouter au `Dockerfile` plus tard.
- **Stripe** (paiement) et la **vérification client** sont prévus mais pas encore
  câblés — voir README, section « Reste à faire ».
