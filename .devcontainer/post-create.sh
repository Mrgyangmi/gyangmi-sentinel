#!/usr/bin/env bash
# First start of the codespace: lab .env, build + start the stack, ATT&CK data, demo admin.
source "$(dirname "$0")/common.sh"

DEMO_ORG_SLUG="${DEMO_ORG_SLUG:-demo}"
DEMO_EMAIL="${DEMO_EMAIL:-admin@demo.gyangmi.example.com}"
DEMO_PASSWORD="${DEMO_PASSWORD:-Demo!Sentinel-2026}"

if [ ! -f .env ]; then
  log "Creating .env with random lab secrets"
  db_pw="$(openssl rand -hex 24)"
  es_pw="$(openssl rand -hex 24)"
  secret="$(openssl rand -hex 48)"
  if [ -n "${CODESPACE_NAME:-}" ] && [ -n "${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-}" ]; then
    public_url="https://${CODESPACE_NAME}-8080.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN}"
  else
    public_url="http://localhost:8080"
  fi
  sed \
    -e "s|CHANGE_ME_strong_db_password|${db_pw}|g" \
    -e "s|CHANGE_ME_strong_elastic_password|${es_pw}|g" \
    -e "s|^SENTINEL_SECRET_KEY=.*|SENTINEL_SECRET_KEY=${secret}|" \
    -e "s|^ES_HEAP=.*|ES_HEAP=512m|" \
    -e "s|^SENTINEL_PUBLIC_BASE_URL=.*|SENTINEL_PUBLIC_BASE_URL=${public_url}|" \
    -e "s|^SENTINEL_CORS_ORIGINS=.*|SENTINEL_CORS_ORIGINS=[\"http://localhost:5173\",\"${public_url}\"]|" \
    .env.example > .env
  chmod 600 .env
else
  log ".env already exists, keeping it"
fi

wait_for_docker

log "Building and starting the stack (first time takes about 5-10 minutes)"
docker compose up -d --build --wait --wait-timeout 900

log "Loading MITRE ATT&CK data"
docker compose exec -T backend python -m app.cli attack-import \
  || echo "warning: ATT&CK import failed; retry later with: docker compose exec backend python -m app.cli attack-import"

log "Creating demo organization and admin"
set -a; source .env; set +a
exists="$(docker compose exec -T postgres psql -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" -tAc \
  "SELECT 1 FROM organizations WHERE slug = '${DEMO_ORG_SLUG}'" || true)"
if [ "${exists}" = "1" ]; then
  echo "Demo organization '${DEMO_ORG_SLUG}' already exists, skipping."
else
  docker compose exec -T backend python -m app.cli bootstrap \
    --org-name "Demo Lab" --org-slug "${DEMO_ORG_SLUG}" \
    --email "${DEMO_EMAIL}" --name "Demo Admin" --password "${DEMO_PASSWORD}"
fi

cat <<MSG

============================================================
 Gyangmi Sentinel is running.
 Open the PORTS tab, then the globe icon next to port 8080.
   Organization: ${DEMO_ORG_SLUG}
   Email:        ${DEMO_EMAIL}
   Password:     ${DEMO_PASSWORD}
 Lab demo only. Stop the codespace after class to save free hours.
============================================================
MSG
