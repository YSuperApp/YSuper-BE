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
    OR (SELECT count(*) FROM public."__EFMigrationsHistory")<>4
 THEN RAISE EXCEPTION 'Fixture data/schema changed'; END IF;
END $$;
SQL
# These names are shared by later isolated fixtures; remove only our temporary CI database/roles.
pg -U ysuper_ci -d ysuper_ci <<'SQL'
DROP DATABASE ysuper;
DROP ROLE ysuper_schema_migrator, ysuper_runtime, ysuper_migrator;
SQL
echo 'PASS restricted owner transfer, recovery roundtrip, unchanged runtime ACLs, DDL, real one-shot/no-op and repeat provisioning denial'
