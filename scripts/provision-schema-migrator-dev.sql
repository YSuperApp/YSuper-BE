-- Execute manually as the existing DEV database owner only, after separate target/approval/CI checks.
-- This one statement is atomic: a failed assertion or ownership change aborts the entire operation.
-- No real password, data write, DROP, or change to ysuper_runtime. Do not use on production.
DO $provision$
DECLARE
    old_role constant text := 'ysuper_migrator';
    new_role constant text := 'ysuper_schema_migrator';
    tables constant text[] := ARRAY[
        'AspNetRoleClaims','AspNetRoles','AspNetUserClaims','AspNetUserLogins',
        'AspNetUserRoles','AspNetUserTokens','AspNetUsers','DataProtectionKeys',
        'IdentityChallenges','IdentityMailboxOutbox','IdentitySessions',
        'IdentityWebBrowsers','IdentityWebSessions','OpenIddictApplications',
        'OpenIddictAuthorizations','OpenIddictScopes','OpenIddictTokens','UserProfiles',
        '__EFMigrationsHistory'];
    sequences constant text[] := ARRAY['AspNetRoleClaims_Id_seq','AspNetUserClaims_Id_seq','DataProtectionKeys_Id_seq'];
    baseline constant text[] := ARRAY['20261226022637_InitialCreate','20261228082752_IdentityFoundation',
        '20261229010000_IdentityMailboxOutbox','20261229023000_IdentityWebSessionVault'];
    before_acl jsonb;
    after_acl jsonb;
    dest text;
    tbl text;
    step integer;
BEGIN
    IF current_database() <> 'ysuper' OR current_user <> old_role OR session_user <> old_role
       OR NOT EXISTS(SELECT 1 FROM pg_database WHERE datname=current_database() AND datdba=(SELECT oid FROM pg_roles WHERE rolname=old_role))
       OR NOT has_schema_privilege(old_role,'public','CREATE')
       OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname=new_role)
       OR NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='ysuper_runtime' AND rolcanlogin
           AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
       OR has_schema_privilege('ysuper_runtime','public','CREATE')
       OR has_database_privilege('ysuper_runtime',current_database(),'CREATE')
    THEN RAISE EXCEPTION 'DEV target/owner/role preflight mismatch'; END IF;
    IF (SELECT array_agg("MigrationId"::text ORDER BY "MigrationId") FROM public."__EFMigrationsHistory") IS DISTINCT FROM baseline
    THEN RAISE EXCEPTION 'DEV baseline mismatch'; END IF;
    IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
         WHERE n.nspname='public' AND c.relkind IN ('r','p','S','v','m','f')) <> cardinality(tables)+cardinality(sequences)
       OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
           WHERE n.nspname='public' AND c.relkind IN ('r','p','S','v','m','f')
           AND (pg_get_userbyid(c.relowner)<>old_role OR NOT ((c.relkind='r' AND c.relname=ANY(tables)) OR (c.relkind='S' AND c.relname=ANY(sequences)))))
       OR EXISTS(SELECT 1 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
           WHERE n.nspname='public' AND c.relkind IN ('r','S') AND a.attacl IS NOT NULL)
       OR EXISTS(SELECT 1 FROM pg_default_acl d WHERE d.defaclrole=(SELECT oid FROM pg_roles WHERE rolname=old_role))
    THEN RAISE EXCEPTION 'DEV object/default or column ACL inventory mismatch'; END IF;
    IF NOT pg_try_advisory_xact_lock(20261229,27001) THEN RAISE EXCEPTION 'Migration lock busy'; END IF;
    PERFORM set_config('lock_timeout','5s',true);
    PERFORM set_config('statement_timeout','60s',true);
    -- Snapshot *all explicit non-owner grants*, ignoring grantor which ownership reassignment rewrites.
    SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY x.relname,x.grantee,x.privilege,x.grantable),'[]') INTO before_acl
    FROM (SELECT c.relname, a.grantee, a.privilege_type privilege, a.is_grantable grantable
          FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
          CROSS JOIN LATERAL aclexplode(CASE WHEN cardinality(c.relacl)>0 THEN c.relacl END) a
          WHERE n.nspname='public' AND c.relkind IN ('r','S') AND a.grantee<>c.relowner) x;
    IF NOT has_table_privilege('ysuper_runtime','public."DataProtectionKeys"','SELECT')
       OR NOT has_table_privilege('ysuper_runtime','public."DataProtectionKeys"','INSERT')
       OR NOT has_table_privilege('ysuper_runtime','public."__EFMigrationsHistory"','SELECT')
       OR has_table_privilege('ysuper_runtime','public."AspNetUsers"','SELECT')
       OR has_table_privilege('ysuper_runtime','public."IdentityWebSessions"','SELECT,INSERT,UPDATE,DELETE')
    THEN RAISE EXCEPTION 'DEV runtime grant preflight mismatch'; END IF;
    -- SQL-created role, login initially has NO password. Rotate via Neon UI, never put a real password in SQL history.
    CREATE ROLE ysuper_schema_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL;
    GRANT CONNECT ON DATABASE ysuper TO ysuper_schema_migrator;
    GRANT USAGE, CREATE ON SCHEMA public TO ysuper_schema_migrator;
    -- The old DB owner can inherit the new ownership and restore it to itself. No reverse membership.
    GRANT ysuper_schema_migrator TO ysuper_migrator WITH INHERIT TRUE, SET TRUE;
    IF NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.roleid=(SELECT oid FROM pg_roles WHERE rolname=new_role)
        AND m.member=(SELECT oid FROM pg_roles WHERE rolname=old_role) AND m.admin_option)
       OR NOT pg_has_role(old_role,new_role,'USAGE')
       OR NOT pg_has_role(old_role,new_role,'SET')
       OR EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=(SELECT oid FROM pg_roles WHERE rolname=new_role))
       OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname=new_role AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
       OR has_database_privilege(new_role,current_database(),'CREATE')
       OR NOT has_schema_privilege(new_role,'public','CREATE')
    THEN RAISE EXCEPTION 'New role or recovery grant not bounded'; END IF;
    -- Prove actual rollback under the existing login (forward, back, forward) before the atomic commit.
    FOR step IN 1..3 LOOP
        dest := CASE WHEN step=2 THEN old_role ELSE new_role END;
        FOREACH tbl IN ARRAY tables LOOP
            EXECUTE format('ALTER TABLE public.%I OWNER TO %I',tbl,dest);
        END LOOP;
        IF EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
           WHERE n.nspname='public' AND c.relkind IN ('r','S') AND pg_get_userbyid(c.relowner)<>dest)
        THEN RAISE EXCEPTION 'Ownership (including implicit sequences) mismatch'; END IF;
        SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY x.relname,x.grantee,x.privilege,x.grantable),'[]') INTO after_acl
        FROM (SELECT c.relname, a.grantee, a.privilege_type privilege, a.is_grantable grantable
              FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
              CROSS JOIN LATERAL aclexplode(CASE WHEN cardinality(c.relacl)>0 THEN c.relacl END) a
              WHERE n.nspname='public' AND c.relkind IN ('r','S') AND a.grantee<>c.relowner) x;
        IF before_acl IS DISTINCT FROM after_acl THEN RAISE EXCEPTION 'Non-owner grants changed'; END IF;
    END LOOP;
    IF (SELECT array_agg("MigrationId"::text ORDER BY "MigrationId") FROM public."__EFMigrationsHistory") IS DISTINCT FROM baseline
       OR has_schema_privilege('ysuper_runtime','public','CREATE')
       OR has_database_privilege('ysuper_runtime',current_database(),'CREATE')
       OR pg_has_role('ysuper_runtime',new_role,'MEMBER')
    THEN RAISE EXCEPTION 'Postcondition failed'; END IF;
    RAISE NOTICE 'PASS exact ownership transfer + recovery roundtrip; non-owner ACL/history unchanged';
END
$provision$;
