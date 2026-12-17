# Shared helpers for the Codespaces scripts. Sourced, not run directly.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

log() { printf '\n==> %s\n' "$*"; }

# docker-in-docker starts its daemon in the background; wait until it answers.
wait_for_docker() {
  for _ in $(seq 1 60); do
    if docker info >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  echo "Docker did not start. Run: bash .devcontainer/post-start.sh" >&2
  return 1
}
