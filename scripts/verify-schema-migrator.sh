#!/usr/bin/env bash
# Isolated Actions PostgreSQL only, not Neon. Deliberately model old owner as a NON-superuser.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${CI_POSTGRES_CONTAINER:-}" =~ ^[a-f0-9]{64}$ ]] || exit 1
pg() { docker exec -i "$CI_POSTGRES_CONTAINER" psql -v ON_ERROR_STOP=1 "$@"; }
pg -U ysuper_ci -d ysuper_ci <<'SQL'
CREATE ROLE ysuper_migrator LOGIN CREATEROLE CREATEDB NOSUPERUSER NOREPLICATION NOBYPASSRLS;
CREATE ROLE ysuper_runtime LOGIN NOCREATEROLE NOCREATEDB NOSUPERUSER NOREPLICATION NOBYPASSRLS;
CREATE DATABASE ysuper OWNER ysuper_migrator;
SQL
pg -U ysuper_migrator -d ysuper < artifacts/migrations/reviewed-base.sql >/dev/null
pg -U ysuper_migrator -d ysuper <<'SQL'
GRANT CONNECT ON DATABASE ysuper TO ysuper_runtime;
GRANT USAGE ON SCHEMA public TO ysuper_runtime;
GRANT SELECT ON public."__EFMigrationsHistory" TO ysuper_runtime;
GRANT SELECT, INSERT ON public."DataProtectionKeys" TO ysuper_runtime;
SQL
# The exact reviewed provisioning SQL, executed as the old role (not CI superuser).
pg -U ysuper_migrator -d ysuper < scripts/provision-schema-migrator-dev.sql
# Only the fixture password is used; the real role is provisioned without an initial password.
pg -U ysuper_ci -d ysuper -c "ALTER ROLE ysuper_schema_migrator PASSWORD 'fixture_schema_migrator_only'"
pg -U ysuper_schema_migrator -d ysuper <<'SQL'
BEGIN;
ALTER TABLE public."UserProfiles" ADD COLUMN "FixtureNullable" text;
CREATE INDEX "FixtureNullableIndex" ON public."UserProfiles" ("FixtureNullable");
CREATE TABLE public."FixtureNewTable" (id uuid PRIMARY KEY);
ROLLBACK;
SQL
pg -U ysuper_runtime -d ysuper <<'SQL'
DO $$ BEGIN
 IF NOT has_table_privilege(current_user,'public."DataProtectionKeys"','SELECT')
    OR NOT has_table_privilege(current_user,'public."DataProtectionKeys"','INSERT')
    OR NOT has_table_privilege(current_user,'public."__EFMigrationsHistory"','SELECT')
    OR has_table_privilege(current_user,'public."DataProtectionKeys"','UPDATE,DELETE,TRUNCATE')
    OR has_table_privilege(current_user,'public."AspNetUsers"','SELECT')
    OR has_schema_privilege(current_user,'public','CREATE')
 THEN RAISE EXCEPTION 'Runtime grant mismatch'; END IF;
END $$;
SELECT count(*) FROM public."__EFMigrationsHistory";
SQL
export YSUPER_MIGRATION_CONNECTION='Host=127.0.0.1;Port=5432;Database=ysuper;Username=ysuper_schema_migrator;Password=fixture_schema_migrator_only;SSL Mode=Disable'
export YSUPER_MIGRATION_EXPECTED_HOST=127.0.0.1 YSUPER_MIGRATION_EXPECTED_DATABASE=ysuper YSUPER_MIGRATION_EXPECTED_ROLE=ysuper_schema_migrator
dotnet bin/Release/net10.0/YSuper-BE.dll --migrate
# No second execution of provisioning is allowed; test that the guard rejects without change.
if pg -U ysuper_migrator -d ysuper < scripts/provision-schema-migrator-dev.sql; then exit 1; fi
pg -U ysuper_schema_migrator -d ysuper <<'SQL'
DO $$ BEGIN
 IF to_regclass('public."FixtureNewTable"') IS NOT NULL OR
    EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='public."UserProfiles"'::regclass AND attname='FixtureNullable' AND NOT attisdropped)
    OR (SELECT count(*) FROM public."__EFMigrationsHistory")<>6
    OR to_regclass('public."NotificationInbox"') IS NULL OR to_regclass('public."NotificationPreferences"') IS NULL
    OR to_regclass('public."MiniAppSsoGrants"') IS NULL
 THEN RAISE EXCEPTION 'Fixture data/schema changed'; END IF;
END $$;
SQL
# Review candidate scoped grant only against isolated fixture, not Neon.
pg -U ysuper_schema_migrator -d ysuper < scripts/miniapp-grants-dev.sql
pg -U ysuper_runtime -d ysuper <<'SQL'
DO $$ BEGIN
 IF NOT has_table_privilege(current_user,'public."MiniAppSsoGrants"','SELECT')
    OR NOT has_column_privilege(current_user,'public."MiniAppSsoGrants"','CodeDigest','INSERT')
    OR NOT has_column_privilege(current_user,'public."MiniAppSsoGrants"','LeaseDigest','UPDATE')
    OR has_column_privilege(current_user,'public."MiniAppSsoGrants"','LeaseDigest','INSERT')
    OR has_column_privilege(current_user,'public."MiniAppSsoGrants"','UserId','UPDATE')
    OR has_column_privilege(current_user,'public."MiniAppSsoGrants"','CodeDigest','UPDATE')
    OR has_table_privilege(current_user,'public."MiniAppSsoGrants"','DELETE,TRUNCATE,TRIGGER')
    OR has_schema_privilege(current_user,'public','CREATE')
 THEN RAISE EXCEPTION 'D-012 runtime scope mismatch'; END IF;
END $$;
SQL
# Verify new notification grants using the same restricted runtime role, CI only.
pg -U ysuper_schema_migrator -d ysuper < scripts/notification-grants-dev.sql
pg -U ysuper_runtime -d ysuper <<'SQL'
DO $notification$ BEGIN
 IF NOT has_table_privilege(current_user,'public."NotificationInbox"','SELECT')
    OR NOT has_column_privilege(current_user,'public."NotificationInbox"','ReadAt','UPDATE')
    OR NOT has_column_privilege(current_user,'public."NotificationInbox"','Visible','INSERT')
    OR has_column_privilege(current_user,'public."NotificationInbox"','UserId','UPDATE')
    OR has_column_privilege(current_user,'public."NotificationInbox"','Visible','UPDATE')
    OR has_column_privilege(current_user,'public."NotificationInbox"','ReadAt','INSERT')
    OR has_table_privilege(current_user,'public."NotificationInbox"','DELETE,TRUNCATE,TRIGGER')
    OR NOT has_column_privilege(current_user,'public."NotificationPreferences"','TripUpdatesEnabled','UPDATE')
    OR has_column_privilege(current_user,'public."NotificationPreferences"','UserId','UPDATE')
    OR has_table_privilege(current_user,'public."NotificationPreferences"','DELETE,TRUNCATE,TRIGGER')
    OR has_schema_privilege(current_user,'public','CREATE')
 THEN RAISE EXCEPTION 'Notification runtime scope mismatch'; END IF;
END $notification$;
SQL
# Seed with the actual restricted table-owning fixture login, not a superuser.
project=tools/IdentityWebSeed/IdentityWebSeed.csproj
dotnet build "$project" --configuration Release
seed() { YSUPER_WEB_SEED_TARGET=ci-release dotnet run --project "$project" --configuration Release --no-build -- "$1"; }
[[ "$(seed release-fixture-plan)" == "outcome=plan role=missing client=missing" ]]
[[ "$(pg -U ysuper_schema_migrator -d ysuper -tA -c 'SELECT count(*) FROM "AspNetRoles"')" == 0 ]]
[[ "$(pg -U ysuper_schema_migrator -d ysuper -tA -c 'SELECT count(*) FROM "OpenIddictApplications"')" == 0 ]]
[[ "$(seed release-fixture-apply)" == "outcome=applied role=created client=created" ]]
[[ "$(seed release-fixture-plan)" == "outcome=plan role=match client=match" ]]
[[ "$(seed release-fixture-apply)" == "outcome=applied role=match client=match" ]]
pg -U ysuper_schema_migrator -d ysuper <<'SQL'
DO $seed_check$ BEGIN
 IF (SELECT count(*) FROM "AspNetRoles")<>1 OR (SELECT count(*) FROM "OpenIddictApplications")<>1 OR
    EXISTS(SELECT 1 FROM "AspNetUsers") OR EXISTS(SELECT 1 FROM "AspNetUserRoles") OR
    EXISTS(SELECT 1 FROM "OpenIddictTokens") OR EXISTS(SELECT 1 FROM "OpenIddictAuthorizations")
 THEN RAISE EXCEPTION 'Unexpected restricted seed scope'; END IF;
END $seed_check$;
SQL
set +e
result=$(YSUPER_WEB_SEED_TARGET=dev-release YSUPER_WEB_SEED_APPROVED_SHA=unapproved dotnet run --project "$project" --configuration Release --no-build -- release-apply 2>&1)
code=$?
set -e
[[ "$code" == 2 && "$result" == "outcome=release-target" ]]
echo 'PASS restricted schema owner seed plan/read-only, create-only, idempotence, no users/tokens, unapproved release denial'
# These names are shared by later isolated fixtures; remove only our temporary CI database/roles.
pg -U ysuper_ci -d ysuper_ci <<'SQL'
DROP DATABASE ysuper;
DROP ROLE ysuper_schema_migrator, ysuper_runtime, ysuper_migrator;
SQL
echo 'PASS restricted owner transfer, recovery roundtrip, unchanged runtime ACLs, DDL, real one-shot/no-op and repeat provisioning denial'
