#!/usr/bin/env bash
# Every start after the first: bring the stack back up (data volumes are kept).
source "$(dirname "$0")/common.sh"

if [ ! -f .env ]; then
  echo "No .env yet; the first-time setup (post-create.sh) will start the stack."
  exit 0
fi
wait_for_docker
log "Starting Gyangmi Sentinel"
docker compose up -d --wait --wait-timeout 600
echo "Ready: open the PORTS tab, then the globe icon next to port 8080."
