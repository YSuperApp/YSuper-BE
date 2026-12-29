-- Candidate for separate, owner-approved, manual DEV DBA retention only.
-- This script is never run by the web host/operator/scheduler or against cloud CI.
-- One transaction, at most 100 ciphertext-free tombstones, >= 7 days after
-- BOTH expiry and last transition/backoff. No active/leased records.
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '15s';
DO $guard$
BEGIN
    IF NOT ((current_database() = 'ysuper' AND current_user = 'ysuper_migrator'
             AND session_user = current_user)
        OR (current_database() = 'ysuper_ci' AND current_user = 'ysuper_ci'
             AND session_user = current_user)) THEN
        RAISE EXCEPTION 'Mailbox retention requires approved DEV migrator or disposable CI owner';
    END IF;
END
$guard$;
WITH cutoff AS (SELECT clock_timestamp() - interval '7 days' AS time),
eligible AS (
    SELECT o."Id" FROM public."IdentityMailboxOutbox" o CROSS JOIN cutoff
    WHERE o."State" IN (2,3) AND o."Ciphertext" IS NULL
      AND o."LeaseId" IS NULL AND o."LeaseUntil" IS NULL
      AND o."ExpiresAt" <= cutoff.time AND o."AvailableAt" <= cutoff.time
    ORDER BY o."ExpiresAt", o."Id" LIMIT 100
    FOR UPDATE OF o SKIP LOCKED
),
removed AS (
    DELETE FROM public."IdentityMailboxOutbox" o USING eligible
    WHERE o."Id" = eligible."Id"
    RETURNING 1
)
SELECT count(*) AS tombstones_removed FROM removed;
COMMIT;
