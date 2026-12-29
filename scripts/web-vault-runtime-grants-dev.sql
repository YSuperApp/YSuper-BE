-- REVIEW ONLY. Existing Backend runtime login; never create a frontend DB role.
-- Cloud application requires owner approval and independent project/branch/database verification.
BEGIN;
DO $guard$
DECLARE r pg_roles%ROWTYPE;
BEGIN
 SELECT * INTO r FROM pg_roles WHERE rolname='ysuper_runtime';
 IF NOT FOUND OR NOT r.rolcanlogin OR r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR
    r.rolbypassrls OR EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid) OR
    NOT has_schema_privilege(r.oid,'public','USAGE') OR
    has_schema_privilege(r.oid,'public','CREATE') OR has_database_privilege(r.oid,current_database(),'CREATE') OR
    EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid
       WHERE n.nspname='public' AND c.relowner=r.oid) OR
    has_table_privilege(r.oid,'public."IdentityWebSessions"','DELETE') OR
    has_table_privilege(r.oid,'public."IdentityWebBrowsers"','DELETE') OR
    has_column_privilege(r.oid,'public."IdentityWebSessions"','expires_at','UPDATE')
 THEN RAISE EXCEPTION 'Existing Backend runtime does not meet reviewed vault boundary'; END IF;
END $guard$;
GRANT SELECT ON public."IdentityWebSessions" TO ysuper_runtime;
GRANT INSERT (id_digest,version,expires_at,access_expires_at,state,ciphertext,revocation_ciphertext)
  ON public."IdentityWebSessions" TO ysuper_runtime;
GRANT UPDATE (version,access_expires_at,state,lease_until,ciphertext,revocation_ciphertext)
  ON public."IdentityWebSessions" TO ysuper_runtime;
GRANT SELECT ON public."IdentityWebBrowsers" TO ysuper_runtime;
GRANT INSERT (id_digest,phase,tx_digest,tx_expires_at,session_digest) ON public."IdentityWebBrowsers" TO ysuper_runtime;
GRANT UPDATE (phase,tx_digest,tx_expires_at,session_digest,changed_at) ON public."IdentityWebBrowsers" TO ysuper_runtime;
COMMIT;
