#!/usr/bin/env bash
# Runs only in the isolated GitHub Actions PostgreSQL service. No cloud resources.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true ]] || { echo "CI fixture only; refuses external DB."; exit 1; }

export ASPNETCORE_ENVIRONMENT=Development
export ConnectionStrings__DefaultConnection='Host=127.0.0.1;Port=5432;Database=ysuper_ci;Username=ysuper_ci;Password=fixture_only_password'
export Cors__AllowedOrigins__0='https://ysuper-ci.example.invalid'
# The local Development file has another loopback origin; it remains local only.
base=http://127.0.0.1:5297
work=$(mktemp -d)
pid=
cleanup() {
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
dotnet bin/Release/net10.0/YSuper-BE.dll --urls "$base" > "$work/app.log" 2>&1 &
pid=$!
is_up=false
for i in {1..40}; do
  if [[ "$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 2 "$base/health/live" || true)" == 200 ]]; then is_up=true; break; fi
  if ! kill -0 "$pid" 2>/dev/null; then break; fi
  sleep 1
done
[[ "$is_up" == true ]] || { echo 'Kestrel failed to start'; exit 1; }
expect_status() {
  local path=$1 expected=$2 actual
  actual=$(curl -sS --max-time 10 -o "$work/body" -w '%{http_code}' "$base$path")
  [[ "$actual" == "$expected" ]] || { echo "$path: expected $expected, got $actual"; exit 1; }
}
expect_status /health/live 200
expect_status /health/ready 503
expect_status /api/v1/info 200
python3 - "$work/body" <<'PY'
import json,sys
with open(sys.argv[1]) as f: data=json.load(f)
assert data == {"name":"YSuper","version":"1.0.0"}
PY
# Pin EF CLI to the existing repository manifest without changing its location.
version=$(python3 -c 'import json; print(json.load(open("dotnet-tools.json"))["tools"]["dotnet-ef"]["version"])')
dotnet tool install dotnet-ef --version "$version" --tool-path "$work/tools"
"$work/tools/dotnet-ef" migrations script --idempotent --no-build --configuration Release --output "$work/baseline.sql"
test -s "$work/baseline.sql"
"$work/tools/dotnet-ef" migrations script 20261228082752_IdentityFoundation 20261229010000_IdentityMailboxOutbox --idempotent --no-build --configuration Release --output "$work/mailbox.sql"
test -s "$work/mailbox.sql"
sha256sum "$work/mailbox.sql"
# Verify the exact generated script in this job's isolated service container,
# not just EF database update. A second apply checks idempotency.
[[ "${CI_POSTGRES_CONTAINER:-}" =~ ^[a-f0-9]{64}$ ]] || { echo 'Missing CI PostgreSQL service container'; exit 1; }
"$work/tools/dotnet-ef" migrations script 0 20261228082752_IdentityFoundation --idempotent --no-build --configuration Release --output "$work/previous.sql"
docker exec -i "$CI_POSTGRES_CONTAINER" psql --no-psqlrc --set ON_ERROR_STOP=1 --username ysuper_ci --dbname ysuper_ci < "$work/previous.sql"
expect_status /health/ready 503
for attempt in 1 2; do
  docker exec -i "$CI_POSTGRES_CONTAINER" psql --no-psqlrc --set ON_ERROR_STOP=1 --username ysuper_ci --dbname ysuper_ci < "$work/mailbox.sql"
done
for attempt in 1 2; do
  docker exec -i "$CI_POSTGRES_CONTAINER" psql --no-psqlrc --set ON_ERROR_STOP=1 --username ysuper_ci --dbname ysuper_ci < "$work/baseline.sql"
done
# EF must recognize the SQL-applied migration and report no new changes.
"$work/tools/dotnet-ef" database update --no-build --configuration Release
expect_status /health/ready 200
curl -fsS --max-time 10 -D "$work/allowed" -o /dev/null -H 'Origin: https://ysuper-ci.example.invalid' "$base/api/v1/info"
grep -Eiq '^access-control-allow-origin: https://ysuper-ci\.example\.invalid[[:space:]]*$' "$work/allowed"
curl -fsS --max-time 10 -D "$work/denied" -o /dev/null -H 'Origin: https://untrusted.example.invalid' "$base/api/v1/info"
if grep -Eiq '^access-control-allow-origin:' "$work/denied"; then echo 'Untrusted origin accepted'; exit 1; fi
curl -fsS --max-time 10 -D "$work/preflight" -o /dev/null -X OPTIONS -H 'Origin: https://ysuper-ci.example.invalid' -H 'Access-Control-Request-Method: GET' "$base/api/v1/info"
grep -Eiq '^access-control-allow-origin: https://ysuper-ci\.example\.invalid[[:space:]]*$' "$work/preflight"
# Publish only reviewed inputs, never connection strings, logs or fixture data.
artifact=artifacts/migrations
mkdir -p "$artifact"
cp "$work/baseline.sql" "$artifact/baseline.sql"
cp "$work/mailbox.sql" "$artifact/mailbox.sql"
git rev-parse HEAD > "$artifact/source-commit.txt"
printf '%s\n' "$version" > "$artifact/ef-tool-version.txt"
(cd "$artifact" && sha256sum baseline.sql mailbox.sql > SHA256SUMS)
echo 'PASS: application info, live, unready before migration, idempotent SQL apply, ready after migration, permitted/denied CORS and preflight' 
