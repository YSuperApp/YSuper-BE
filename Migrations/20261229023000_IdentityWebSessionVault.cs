using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using YSuper_BE.Data;

namespace YSuper_BE.Migrations;

// SQL-owned operational tables, deliberately not EF tracked entities. No role, credentials, grants, seed or account DML.
[DbContext(typeof(AppDbContext))]
[Migration("20261229023000_IdentityWebSessionVault")]
public sealed class IdentityWebSessionVault : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        CREATE TABLE public."IdentityWebSessions" (
          id_digest text PRIMARY KEY CHECK (id_digest ~ '^[0-9a-f]{64}$'),
          version uuid NOT NULL,
          created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
          expires_at timestamptz NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + interval '604800 seconds'),
          access_expires_at timestamptz NOT NULL CHECK (access_expires_at <= expires_at),
          state text NOT NULL CHECK (state IN ('active','refreshing','terminal')),
          lease_until timestamptz,
          ciphertext text,
          revocation_ciphertext text CHECK (revocation_ciphertext IS NULL OR length(revocation_ciphertext) BETWEEN 39 AND 8192),
          CHECK ((state = 'terminal' AND ciphertext IS NULL AND lease_until IS NULL)
            OR (state = 'active' AND ciphertext IS NOT NULL AND lease_until IS NULL)
            OR (state = 'refreshing' AND ciphertext IS NOT NULL AND lease_until IS NOT NULL AND lease_until <= expires_at)),
          CHECK (ciphertext IS NULL OR length(ciphertext) BETWEEN 39 AND 32768)
        );
        CREATE INDEX ix_identity_web_sessions_expiry ON public."IdentityWebSessions" (expires_at);
        REVOKE ALL ON public."IdentityWebSessions" FROM PUBLIC;
        CREATE TABLE public."IdentityWebBrowsers" (
          id_digest text PRIMARY KEY CHECK (id_digest ~ '^[0-9a-f]{64}$'),
          phase text NOT NULL CHECK (phase IN ('idle','pending','claimed','active')),
          tx_digest text CHECK (tx_digest IS NULL OR tx_digest ~ '^[0-9a-f]{64}$'),
          tx_expires_at timestamptz,
          session_digest text REFERENCES public."IdentityWebSessions"(id_digest),
          changed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
          CHECK ((phase='idle' AND tx_digest IS NULL AND tx_expires_at IS NULL AND session_digest IS NULL)
              OR (phase IN ('pending','claimed') AND tx_digest IS NOT NULL AND tx_expires_at IS NOT NULL AND session_digest IS NULL)
              OR (phase='active' AND tx_digest IS NULL AND tx_expires_at IS NULL AND session_digest IS NOT NULL))
        );
        CREATE UNIQUE INDEX ix_identity_web_browser_session ON public."IdentityWebBrowsers"(session_digest) WHERE session_digest IS NOT NULL;
        CREATE INDEX ix_identity_web_browser_changed ON public."IdentityWebBrowsers"(changed_at);
        REVOKE ALL ON public."IdentityWebBrowsers" FROM PUBLIC;
        """);
    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        DROP TABLE public."IdentityWebBrowsers";
        DROP TABLE public."IdentityWebSessions";
        """);
}
