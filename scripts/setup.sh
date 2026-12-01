#!/usr/bin/env bash
# CRA Compass — first-time setup on Linux/macOS.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
backend="$root/backend"
frontend="$root/frontend"

python3 -m venv "$backend/.venv"
"$backend/.venv/bin/python" -m pip install --upgrade pip
"$backend/.venv/bin/python" -m pip install -r "$backend/requirements.txt" -r "$backend/requirements-dev.txt"

if [ ! -f "$root/.env" ]; then
    cp "$root/.env.example" "$root/.env"
    secret="$("$backend/.venv/bin/python" -c 'import secrets;print(secrets.token_urlsafe(48))')"
    sed -i.bak "s|^SECRET_KEY=.*|SECRET_KEY=$secret|" "$root/.env" && rm -f "$root/.env.bak"
    echo "Created .env with a generated SECRET_KEY"
fi

(cd "$backend" && .venv/bin/alembic upgrade head)
(cd "$frontend" && npm install)

echo "Setup complete. Start the stack with: scripts/dev.sh"
