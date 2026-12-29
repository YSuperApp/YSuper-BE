#!/usr/bin/env bash
# Disposable CI PostgreSQL only. No cloud secrets/connection string.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${CI_POSTGRES_CONTAINER:-}" =~ ^[a-f0-9]{64}$ ]] || exit 1
psql_ci() {
    docker exec -i "$CI_POSTGRES_CONTAINER" psql --no-psqlrc --set ON_ERROR_STOP=1 --username ysuper_ci --dbname ysuper_ci "$@"
}
psql_ci <<'SQL'
DO $$ BEGIN
 IF current_database() <> 'ysuper_ci' OR current_user <> 'ysuper_ci' OR
    EXISTS(SELECT 1 FROM public."IdentityMailboxOutbox") THEN
   RAISE EXCEPTION 'Expected empty disposable mailbox';
 END IF;
END $$;
INSERT INTO public."IdentityMailboxOutbox" ("Id","CreatedAt","ExpiresAt","AvailableAt","State","Ciphertext")
SELECT gen_random_uuid(),now()-interval '10 days',now()-interval '9 days',now()-interval '8 days',2,NULL
FROM generate_series(1,101);
-- Old creation/expiry but recent scrub; recent expiry; active expired ciphertext; active future ciphertext.
INSERT INTO public."IdentityMailboxOutbox" ("Id","CreatedAt","ExpiresAt","AvailableAt","State","Ciphertext")
VALUES(gen_random_uuid(),now()-interval '10 days',now()-interval '9 days',now()-interval '1 day',3,NULL),
      (gen_random_uuid(),now()-interval '2 days',now()-interval '1 day',now()-interval '9 days',2,NULL),
      (gen_random_uuid(),now()-interval '10 days',now()-interval '9 days',now()-interval '9 days',0,'fixture-old'),
      (gen_random_uuid(),now(),now()+interval '1 hour',now(),0,'fixture-active');
SQL
psql_ci < scripts/mailbox-retention-dev.sql
[[ "$(psql_ci -tA -c 'SELECT count(*) FROM public."IdentityMailboxOutbox"')" == 5 ]]
psql_ci < scripts/mailbox-retention-dev.sql
[[ "$(psql_ci -tA -c 'SELECT count(*) FROM public."IdentityMailboxOutbox"')" == 4 ]]
psql_ci < scripts/mailbox-retention-dev.sql
[[ "$(psql_ci -tA -c 'SELECT count(*) FROM public."IdentityMailboxOutbox"')" == 4 ]]
[[ "$(psql_ci -tA -c 'SELECT count(*) FROM public."IdentityMailboxOutbox" WHERE "Ciphertext" IS NOT NULL')" == 2 ]]
psql_ci -c 'DELETE FROM public."IdentityMailboxOutbox"' >/dev/null
echo 'PASS retention deletes only eligible old ciphertext-free terminal rows, max 100, retains recent and active rows, idempotent repeat'
