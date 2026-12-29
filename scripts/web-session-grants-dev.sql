-- REVIEW ONLY. Role must already exist as a separately owner-approved dedicated DEV LOGIN.
-- This file neither creates role/credentials nor runs on cloud automatically. Verify project/branch/db independently.
BEGIN;
DO $guard$
DECLARE r pg_roles%ROWTYPE;
BEGIN
 SELECT * INTO r FROM pg_roles WHERE rolname='ysuper_web_bff';
 IF NOT FOUND OR NOT r.rolcanlogin OR r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR
    r.rolbypassrls OR r.rolinherit OR EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid) OR
    has_schema_privilege(r.oid,'public','CREATE') OR has_database_privilege(r.oid,current_database(),'CREATE') OR
    EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid
      WHERE n.nspname='public' AND c.relowner=r.oid)
 THEN RAISE EXCEPTION 'Dedicated web session role does not meet review boundary'; END IF;
END $guard$;
GRANT USAGE ON SCHEMA public TO ysuper_web_bff;
GRANT SELECT ON public."IdentityWebSessions" TO ysuper_web_bff;
GRANT INSERT (id_digest,version,expires_at,access_expires_at,state,ciphertext,revocation_ciphertext)
  ON public."IdentityWebSessions" TO ysuper_web_bff;
GRANT UPDATE (version, access_expires_at, state, lease_until, ciphertext, revocation_ciphertext)
  ON public."IdentityWebSessions" TO ysuper_web_bff;
GRANT SELECT ON public."IdentityWebBrowsers" TO ysuper_web_bff;
GRANT INSERT (id_digest,phase,tx_digest,tx_expires_at,session_digest) ON public."IdentityWebBrowsers" TO ysuper_web_bff;
GRANT UPDATE (phase,tx_digest,tx_expires_at,session_digest,changed_at) ON public."IdentityWebBrowsers" TO ysuper_web_bff;
COMMIT;
