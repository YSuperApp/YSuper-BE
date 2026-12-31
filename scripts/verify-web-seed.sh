#!/usr/bin/env bash
# CI disposable PostgreSQL only. No DEV/cloud connection or secret.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${CI_POSTGRES_CONTAINER:-}" =~ ^[a-f0-9]{64}$ ]] || exit 1
export YSUPER_WEB_SEED_TARGET=ci
project=tools/IdentityWebSeed/IdentityWebSeed.csproj
psql_ci() { docker exec -i "$CI_POSTGRES_CONTAINER" psql --no-psqlrc --set ON_ERROR_STOP=1 --username ysuper_ci --dbname ysuper_ci "$@"; }
run() { dotnet run --project "$project" --configuration Release --no-build -- "$1"; }
deny() { local expected=$1 command=$2 result code; set +e; result=$(run "$command" 2>&1); code=$?; set -e; [[ "$code" -ne 0 && "$result" == "outcome=$expected" ]]; }
# This check executes immediately after verify-foundation, before other identity fixture tests.
psql_ci <<'SQL'
DO $$ BEGIN
 IF current_database() <> 'ysuper_ci' OR current_user <> 'ysuper_ci' OR
    EXISTS(SELECT 1 FROM "AspNetRoles") OR EXISTS(SELECT 1 FROM "OpenIddictApplications") OR
    EXISTS(SELECT 1 FROM "AspNetUsers") THEN RAISE EXCEPTION 'Expected disposable empty identity fixture'; END IF;
END $$;
SQL
dotnet build "$project" --configuration Release
[[ "$(run plan)" == "outcome=plan role=missing client=missing" ]]
[[ "$(psql_ci -tA -c 'SELECT count(*) FROM "AspNetRoles"')" == 0 ]]
[[ "$(psql_ci -tA -c 'SELECT count(*) FROM "OpenIddictApplications"')" == 0 ]]
deny target apply
[[ "$(run fixture-apply)" == "outcome=applied role=created client=created" ]]
[[ "$(run plan)" == "outcome=plan role=match client=match" ]]
[[ "$(run fixture-apply)" == "outcome=applied role=match client=match" ]]
psql_ci <<'SQL'
DO $$ BEGIN
 IF (SELECT count(*) FROM "AspNetRoles") <> 1 OR (SELECT count(*) FROM "OpenIddictApplications") <> 1 OR
    EXISTS(SELECT 1 FROM "AspNetUsers") OR EXISTS(SELECT 1 FROM "AspNetUserRoles") OR
    EXISTS(SELECT 1 FROM "OpenIddictAuthorizations") OR EXISTS(SELECT 1 FROM "OpenIddictTokens") OR
    NOT EXISTS(SELECT 1 FROM "AspNetRoles" WHERE "Name"='Customer' AND "NormalizedName"='CUSTOMER') OR
    NOT EXISTS(SELECT 1 FROM "OpenIddictApplications" WHERE "ClientId"='ysuper-web-dev' AND "ClientType"='public' AND "ClientSecret" IS NULL)
 THEN RAISE EXCEPTION 'Unexpected seed scope'; END IF;
END $$;
SQL
# Test exact separately approved DEV configuration script on the isolated fixture.
psql_ci < scripts/profile-write-client-dev.sql
psql_ci < scripts/profile-write-client-dev.sql
psql_ci <<'SQL'
DO $$ BEGIN
 IF (SELECT count(*) FROM public."OpenIddictApplications" WHERE "ClientId"='ysuper-web-dev'
   AND jsonb_array_length("Permissions"::jsonb)=7 AND "Permissions"::jsonb ? 'scp:profile.write'
   AND "Requirements"::jsonb='["ft:pkce"]'::jsonb)<>1
 THEN RAISE EXCEPTION 'Expected only limited client scope'; END IF;
END $$;
SQL
# New independent scopes are candidate-only and not added by initial seed.
psql_ci < scripts/notification-client-scopes-dev.sql
psql_ci < scripts/notification-client-scopes-dev.sql
psql_ci <<'SQL'
DO $notify$ BEGIN
 IF (SELECT count(*) FROM public."OpenIddictApplications" WHERE "ClientId"='ysuper-web-dev'
   AND jsonb_array_length("Permissions"::jsonb)=9 AND "Permissions"::jsonb ? 'scp:profile.write'
   AND "Permissions"::jsonb ? 'scp:notifications.read' AND "Permissions"::jsonb ? 'scp:notifications.write'
   AND "Requirements"::jsonb='["ft:pkce"]'::jsonb)<>1
 THEN RAISE EXCEPTION 'Unexpected notification scope'; END IF;
END $notify$;
UPDATE public."OpenIddictApplications" SET "Permissions"=("Permissions"::jsonb || '["scp:admin.read"]'::jsonb)::text;
SQL
if psql_ci < scripts/notification-client-scopes-dev.sql; then echo 'Unexpected notification permission drift accepted'; exit 1; fi
psql_ci <<'SQL'
UPDATE public."OpenIddictApplications" SET "Permissions"=("Permissions"::jsonb - 'scp:notifications.read' - 'scp:notifications.write')::text;
SQL
if psql_ci < scripts/profile-write-client-dev.sql ; then echo 'Unexpected permission drift accepted'; exit 1; fi
psql_ci <<'SQL'
UPDATE public."OpenIddictApplications" SET "Permissions"=("Permissions"::jsonb - 'scp:admin.read' - 'scp:profile.write')::text;
-- Deliberate disposable drift. A role must not be created when conflicting client exists.
DELETE FROM "AspNetRoles" WHERE "Name"='Customer';
UPDATE "OpenIddictApplications" SET "ConsentType"='implicit' WHERE "ClientId"='ysuper-web-dev';
SQL
deny client-mismatch plan
deny client-mismatch fixture-apply
[[ "$(psql_ci -tA -c 'SELECT count(*) FROM "AspNetRoles"')" == 0 ]]
[[ "$(psql_ci -tA -c 'SELECT "ConsentType" FROM "OpenIddictApplications"')" == implicit ]]
psql_ci <<'SQL'
DELETE FROM "OpenIddictApplications" WHERE "ClientId"='ysuper-web-dev';
INSERT INTO "AspNetRoles" ("Id","Name","NormalizedName","ConcurrencyStamp") VALUES (gen_random_uuid(),'customer','CUSTOMER','fixture');
SQL
deny role-mismatch fixture-apply
[[ "$(psql_ci -tA -c 'SELECT count(*) FROM "OpenIddictApplications"')" == 0 ]]
[[ "$(psql_ci -tA -c 'SELECT "Name" FROM "AspNetRoles"')" == customer ]]
# Only remove synthetic fixture rows, never execute on a cloud DB.
psql_ci <<'SQL'
DELETE FROM "AspNetRoles" WHERE "Name"='customer';
SQL
# Noninteractive actual target blocked before any credential lookup or network.
set +e
result=$(env -u GITHUB_ACTIONS YSUPER_WEB_SEED_TARGET=dev dotnet run --project "$project" --configuration Release --no-build -- apply </dev/null 2>&1)
code=$?
set -e
[[ "$code" == 2 && "$result" == 'outcome=noninteractive' ]]
git diff --exit-code -- packages.lock.json
echo 'PASS isolated owner seed: plan no-write, create only Customer+web public client, repeated no-op, mismatched role/client atomic fail closed, no users/grants/tokens, noninteractive DEV deny'
