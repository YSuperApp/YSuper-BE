#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true ]] || exit 1
export YSUPER_IDENTITY_SPIKE=true
export FIXTURE_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32) + "Aa1!")')"
echo "::add-mask::$FIXTURE_PASSWORD"
dotnet run --project tests/IdentitySpike/IdentitySpike.csproj --no-build --configuration Release > /tmp/identity-spike.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; rm -f /tmp/identity-spike.log' EXIT
for i in {1..60}; do
  if curl -fsS -o /dev/null http://127.0.0.1:5298/fixture/alive; then
    python3 tests/IdentitySpike/smoke.py
    exit 0
  fi
  if ! kill -0 "$pid" 2>/dev/null; then echo "Identity spike process exited"; exit 1; fi
  sleep 1
done
echo 'Identity spike startup timeout'; exit 1
