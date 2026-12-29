#!/usr/bin/env bash
# Runs only against the disposable PostgreSQL service after verify-foundation.sh.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${CI_POSTGRES_CONTAINER:-}" =~ ^[a-f0-9]{64}$ ]] || exit 1
docker exec -i "$CI_POSTGRES_CONTAINER" psql --no-psqlrc --set ON_ERROR_STOP=1 --username ysuper_ci --dbname ysuper_ci <<'SQL'
BEGIN;
DO $$
BEGIN
 IF current_database() <> 'ysuper_ci' OR (SELECT count(*) FROM "__EFMigrationsHistory" WHERE "MigrationId" IN ('20261226022637_InitialCreate','20261228082752_IdentityFoundation','20261229010000_IdentityMailboxOutbox','20261229023000_IdentityWebSessionVault')) <> 4 THEN
   RAISE EXCEPTION 'Wrong CI DB or migration history';
 END IF;
 IF to_regclass('public."IdentityWebSessions"') IS NULL OR
    to_regclass('public."IdentityWebBrowsers"') IS NULL OR
    to_regclass('public."IdentityMailboxOutbox"') IS NULL OR
    to_regclass('public."OpenIddictApplications"') IS NULL OR
    to_regclass('public."OpenIddictAuthorizations"') IS NULL OR
    to_regclass('public."OpenIddictTokens"') IS NULL OR
    to_regclass('public."OpenIddictScopes"') IS NULL OR
    to_regclass('public."DataProtectionKeys"') IS NULL OR
    to_regclass('public."AspNetRoles"') IS NULL THEN
   RAISE EXCEPTION 'Provider schema missing';
 END IF;
 IF (SELECT count(*) FROM "AspNetUsers") <> 0 OR (SELECT count(*) FROM "IdentitySessions") <> 0 THEN
   RAISE EXCEPTION 'Unexpected seeded user/session';
 END IF;
END $$;
INSERT INTO "AspNetUsers" ("Id","Email","NormalizedEmail","UserName","NormalizedUserName","CreatedAt","UpdatedAt","EmailConfirmed","PhoneNumberConfirmed","TwoFactorEnabled","LockoutEnabled","AccessFailedCount")
VALUES ('00000000-0000-4000-8000-000000000001','a@example.invalid','A@EXAMPLE.INVALID','a@example.invalid','A@EXAMPLE.INVALID',now(),now(),true,false,false,true,0),
       ('00000000-0000-4000-8000-000000000002','b@example.invalid','B@EXAMPLE.INVALID','b@example.invalid','B@EXAMPLE.INVALID',now(),now(),true,false,false,true,0);
INSERT INTO "UserProfiles" ("UserId","DisplayName","CreatedAt","UpdatedAt","Version")
VALUES ('00000000-0000-4000-8000-000000000001','Fixture A',now(),now(),gen_random_uuid()),
       ('00000000-0000-4000-8000-000000000002','Fixture B',now(),now(),gen_random_uuid());
DO $$
BEGIN
 BEGIN
  UPDATE "AspNetUsers" SET "NormalizedEmail"='A@EXAMPLE.INVALID' WHERE "Id"='00000000-0000-4000-8000-000000000002';
  RAISE EXCEPTION 'Duplicate canonical email accepted';
 EXCEPTION WHEN unique_violation THEN NULL;
 END;
 BEGIN
  INSERT INTO "UserProfiles" ("UserId","DisplayName","CreatedAt","UpdatedAt","Version") VALUES (gen_random_uuid(),'Orphan',now(),now(),gen_random_uuid());
  RAISE EXCEPTION 'Profile FK accepted orphan';
 EXCEPTION WHEN foreign_key_violation THEN NULL;
 END;
 BEGIN
  INSERT INTO "IdentitySessions" ("Id","UserId","ClientId","CreatedAt","LastSeenAt","ExpiresAt","Version")
  VALUES (gen_random_uuid(),'00000000-0000-4000-8000-000000000001','fixture',now(),now(),now()+interval '8 days',gen_random_uuid());
  RAISE EXCEPTION 'Session beyond maximum accepted';
 EXCEPTION WHEN check_violation THEN NULL;
 END;
 BEGIN
  INSERT INTO "IdentityChallenges" ("Id","UserId","Kind","Digest","CreatedAt","ExpiresAt","Attempts","MaxAttempts","Version")
  VALUES (gen_random_uuid(),'00000000-0000-4000-8000-000000000001',1,repeat('a',64),now(),now()+interval '10 minutes',6,5,gen_random_uuid());
  RAISE EXCEPTION 'Challenge exceeded attempt limit';
 EXCEPTION WHEN check_violation THEN NULL;
 END;
END $$;
INSERT INTO "IdentitySessions" ("Id","UserId","ClientId","CreatedAt","LastSeenAt","ExpiresAt","Version")
VALUES ('00000000-0000-4000-8000-000000000003','00000000-0000-4000-8000-000000000001','fixture',now(),now(),now()+interval '7 days',gen_random_uuid());
CREATE ROLE ysuper_runtime_ci NOLOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO ysuper_runtime_ci;
GRANT SELECT ON "__EFMigrationsHistory","AspNetUsers" TO ysuper_runtime_ci;
GRANT SELECT,UPDATE ON "UserProfiles","IdentitySessions" TO ysuper_runtime_ci;
SET ROLE ysuper_runtime_ci;
UPDATE "UserProfiles" SET "DisplayName"='Updated A',"Version"=gen_random_uuid() WHERE "UserId"='00000000-0000-4000-8000-000000000001';
UPDATE "IdentitySessions" SET "RevokedAt"=now(),"Version"=gen_random_uuid() WHERE "Id"='00000000-0000-4000-8000-000000000003';
DO $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM "UserProfiles" WHERE "UserId"='00000000-0000-4000-8000-000000000001' AND "DisplayName"='Updated A')
    OR NOT EXISTS (SELECT 1 FROM "UserProfiles" WHERE "UserId"='00000000-0000-4000-8000-000000000002' AND "DisplayName"='Fixture B')
    OR NOT EXISTS (SELECT 1 FROM "IdentitySessions" WHERE "Id"='00000000-0000-4000-8000-000000000003' AND "RevokedAt" IS NOT NULL) THEN
     RAISE EXCEPTION 'Fixture CRUD failed';
 END IF;
 BEGIN CREATE TABLE unauthorized_ddl (id integer); RAISE EXCEPTION 'Runtime DDL allowed';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN UPDATE "__EFMigrationsHistory" SET "ProductVersion"='tampered'; RAISE EXCEPTION 'Runtime history write allowed';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
ROLLBACK;
SQL
echo 'PASS identity tables, canonical uniqueness, profile FK, expiry/attempt constraints, fixture CRUD and runtime privilege boundaries (not per-user API authorization)'
