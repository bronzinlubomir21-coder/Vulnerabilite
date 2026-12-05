FROM caddy:2-alpine
# Le Caddyfile est integre a l'image (le gestionnaire Docker de Hostinger ne
# copie que docker-compose.yml dans le dossier du projet, pas les autres
# fichiers : un montage ./Caddyfile echouerait).
COPY Caddyfile /etc/caddy/Caddyfile
