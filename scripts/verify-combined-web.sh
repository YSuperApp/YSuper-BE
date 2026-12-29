#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test -n "${CI_POSTGRES_CONTAINER:-}"
test -d "${FIXTURE_FE_DIR:?Pinned checkout required}"
test "$(git -C "$FIXTURE_FE_DIR" rev-parse HEAD)" = 108012b4ca64c884b10e79e592b2acefba515f11
git -C "$FIXTURE_FE_DIR" diff --exit-code -- server package.json package-lock.json
for sql in baseline mailbox web-session; do test -s "artifacts/migrations/$sql.sql"; done
(cd artifacts/migrations && sha256sum --check SHA256SUMS)
# Dedicated disposable DB in the Actions postgres service, not Neon.
docker exec -i "$CI_POSTGRES_CONTAINER" psql --no-psqlrc --set ON_ERROR_STOP=1 --username ysuper_ci --dbname ysuper_ci <<'SQL'
CREATE DATABASE ysuper_combined_ci;
CREATE ROLE ysuper_runtime LOGIN NOINHERIT PASSWORD 'runtime_fixture_only_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
SQL
for sql in baseline mailbox web-session; do
  docker exec -i "$CI_POSTGRES_CONTAINER" psql --no-psqlrc --set ON_ERROR_STOP=1 --username ysuper_ci --dbname ysuper_combined_ci < "artifacts/migrations/$sql.sql" >/dev/null
done
docker exec -i "$CI_POSTGRES_CONTAINER" psql --no-psqlrc --set ON_ERROR_STOP=1 --username ysuper_ci --dbname ysuper_combined_ci <<'SQL'
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO ysuper_runtime;
GRANT SELECT ON "__EFMigrationsHistory","AspNetRoles","OpenIddictApplications","OpenIddictScopes" TO ysuper_runtime;
GRANT SELECT,INSERT ON "DataProtectionKeys","AspNetUserRoles" TO ysuper_runtime;
GRANT SELECT,INSERT,UPDATE ON "AspNetUsers","UserProfiles","IdentitySessions","IdentityChallenges","OpenIddictTokens","OpenIddictAuthorizations" TO ysuper_runtime;
SQL
docker exec -i "$CI_POSTGRES_CONTAINER" psql --no-psqlrc --set ON_ERROR_STOP=1 --username ysuper_ci --dbname ysuper_combined_ci < scripts/web-vault-runtime-grants-dev.sql
YSUPER_COMBINED_FIXTURE=isolated dotnet run --project tests/CombinedWebIdentity/CombinedWebIdentity.csproj --configuration Release
