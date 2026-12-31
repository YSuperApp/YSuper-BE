-- Reviewed one-time configuration (not a schema migration). Run ONLY on Neon
-- YSuperApp / YSuper / branch dev / database ysuper as authorized schema owner; candidate only after G5 PASS and explicit scope approval.
-- CI fixture pair is accepted solely for disposable verification. No users, roles,
-- tokens, authorizations, redirects, secrets or schema are modified.
DO $notification_scopes$
DECLARE
  old_permissions jsonb := '["ept:authorization","ept:token","gt:authorization_code","gt:refresh_token","rst:code","scp:profile.read","scp:profile.write"]';
  new_permissions jsonb := old_permissions || '["scp:notifications.read","scp:notifications.write"]'::jsonb;
  actual_permissions jsonb;
  affected integer;
BEGIN
  IF NOT ((current_database()='ysuper' AND current_user='ysuper_schema_migrator')
       OR (current_database()='ysuper_ci' AND current_user='ysuper_ci'))
  THEN RAISE EXCEPTION 'Unexpected database or operator'; END IF;
  PERFORM pg_advisory_xact_lock(440022,1);
  IF (SELECT count(*) FROM public."OpenIddictApplications") <> 1
    OR EXISTS(SELECT 1 FROM public."IdentitySessions" WHERE "RevokedAt" IS NULL AND "ExpiresAt">now())
  THEN RAISE EXCEPTION 'Unexpected clients or active sessions'; END IF;
  SELECT "Permissions"::jsonb INTO STRICT actual_permissions
    FROM public."OpenIddictApplications"
    WHERE "ClientId"='ysuper-web-dev' AND "ApplicationType"='web'
      AND "ClientType"='public' AND "ConsentType"='explicit' AND "ClientSecret" IS NULL
      AND "JsonWebKeySet" IS NULL
      AND "RedirectUris"::jsonb='["https://ysuper-fe-dev.vercel.app/api/auth-callback"]'::jsonb
      AND "Requirements"::jsonb='["ft:pkce"]'::jsonb
      AND COALESCE("PostLogoutRedirectUris"::jsonb,'[]'::jsonb)='[]'::jsonb
    FOR UPDATE;
  IF jsonb_typeof(actual_permissions) IS DISTINCT FROM 'array'
  THEN RAISE EXCEPTION 'Unexpected permissions'; END IF;
  IF jsonb_array_length(actual_permissions)=9 AND actual_permissions @> new_permissions AND actual_permissions <@ new_permissions
  THEN RAISE NOTICE 'Already configured (no-op)'; RETURN; END IF;
  IF NOT (jsonb_array_length(actual_permissions)=7 AND actual_permissions @> old_permissions AND actual_permissions <@ old_permissions)
  THEN RAISE EXCEPTION 'Unexpected permissions'; END IF;
  UPDATE public."OpenIddictApplications"
    SET "Permissions"=(actual_permissions || '["scp:notifications.read","scp:notifications.write"]'::jsonb)::text,
        "ConcurrencyToken"=gen_random_uuid()::text
    WHERE "ClientId"='ysuper-web-dev';
  GET DIAGNOSTICS affected = ROW_COUNT;
  IF affected<>1 THEN RAISE EXCEPTION 'Expected one exact client'; END IF;
  RAISE NOTICE 'Updated one client: only notification read/write scopes added';
END
$notification_scopes$;
