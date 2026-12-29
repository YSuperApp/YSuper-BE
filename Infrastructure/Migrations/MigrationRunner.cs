using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Npgsql;
using YSuper_BE.Data;

namespace YSuper_BE.Infrastructure.Migrations;

/// <summary>Explicit one-shot entry point. Never called by normal API startup.</summary>
public static class MigrationRunner
{
    private static readonly string[] ReviewedBaseline = [
        "20261226022637_InitialCreate", "20261228082752_IdentityFoundation",
        "20261229010000_IdentityMailboxOutbox", "20261229023000_IdentityWebSessionVault"
    ];

    public static async Task<int> RunAsync(bool checkOnly = false)
    {
        try
        {
            // Only this process receives this secret. Do not fall back to the runtime connection.
            var secret = Required("YSUPER_MIGRATION_CONNECTION");
            var host = Required("YSUPER_MIGRATION_EXPECTED_HOST");
            var database = Required("YSUPER_MIGRATION_EXPECTED_DATABASE");
            var role = Required("YSUPER_MIGRATION_EXPECTED_ROLE");
            var cs = new NpgsqlConnectionStringBuilder(secret);
            bool fixture = Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && host == "127.0.0.1"
                && ((database == "ysuper_migration_ci" && role == "ysuper_migration_ci")
                    || (database == "ysuper" && role == "ysuper_schema_migrator"));
            if (cs.Host != host || cs.Database != database || cs.Username != role
                || host.Contains(',') || host.Contains("-pooler", StringComparison.OrdinalIgnoreCase)
                || (!fixture && cs.SslMode != SslMode.VerifyFull)
                || (fixture && cs.Port != 5432)
                || cs.Port != 5432 || role == "ysuper_runtime")
                return Denied("connection-target-or-tls");
            cs.SearchPath = "public";
            cs.Pooling = false;
            cs.Multiplexing = false;
            cs.Timeout = 15;
            cs.CommandTimeout = 60;
            cs.IncludeErrorDetail = false;
            cs.LogParameters = false;

            // No web host, auth middleware, service secrets, or runtime connection is used here.
            var options = new DbContextOptionsBuilder<AppDbContext>()
                .UseNpgsql(cs.ConnectionString).UseOpenIddict().Options;
            await using var db = new AppDbContext(options);
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(5));
            var ct = timeout.Token;
            await db.Database.OpenConnectionAsync(ct);
            var connection = db.Database.GetDbConnection();
            await using (var check = connection.CreateCommand())
            {
                check.CommandText = """
                    SELECT current_database(), current_user, session_user,
                           NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
                           AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid)
                    FROM pg_roles r WHERE r.rolname = current_user
                    """;
                await using var reader = await check.ExecuteReaderAsync(ct);
                if (!await reader.ReadAsync(ct) || reader.GetString(0) != database ||
                    reader.GetString(1) != role || reader.GetString(2) != role || !reader.GetBoolean(3))
                    return Denied("wrong-or-overprivileged-role");
            }
            // Session lock across history inspection and EF migration. Direct connection only.
            await using (var guard = connection.CreateCommand())
            {
                guard.CommandText = "SELECT pg_try_advisory_lock(20261229, 27001)";
                if (await guard.ExecuteScalarAsync(ct) is not true) return Denied("migration-already-running");
            }
            // Connection disposal releases advisory lock even on error.
            var assembly = db.GetService<IMigrationsAssembly>();
            var known = db.Database.GetMigrations().ToArray();
            var applied = (await db.Database.GetAppliedMigrationsAsync(ct)).ToArray();
            if (!known.Take(ReviewedBaseline.Length).SequenceEqual(ReviewedBaseline) ||
                applied.Length < ReviewedBaseline.Length || applied.Length > known.Length ||
                !known.Take(applied.Length).SequenceEqual(applied))
                return Denied("migration-history-mismatch-or-unprovisioned-baseline");
            if (db.Database.HasPendingModelChanges()) return Denied("model-snapshot-drift");
            var pending = known.Skip(applied.Length).ToArray();
            // Credential cutover preflight must never apply even an additive migration.
            if (checkOnly && pending.Length != 0) return Denied("preflight-pending-migrations");
            foreach (var id in pending)
            {
                var migration = assembly.CreateMigration(assembly.Migrations[id], db.Database.ProviderName!);
                if (migration.UpOperations.Count == 0 || !migration.UpOperations.All(IsAdditive))
                    return Denied("manual-review-required-" + id);
            }
            if (pending.Length == 0)
            {
                Console.WriteLine("PASS migration no-op; history matches exact build");
                return 0;
            }
            // EF uses its own migration transaction and lock. No destructive/raw SQL operations are admitted.
            await db.Database.MigrateAsync(ct);
            var after = (await db.Database.GetAppliedMigrationsAsync(ct)).ToArray();
            if (!after.SequenceEqual(known)) return Denied("post-migration-history-mismatch");
            Console.WriteLine($"PASS migration applied {pending.Length} reviewed additive migration(s)");
            return 0;
        }
        catch (Exception)
        {
            // Never emit secrets, connection strings, row values or SQL errors in release logs.
            return Denied("execution-failed");
        }
    }

    // Conservative automatic-release policy, not a sandbox. PR review of the exact migration
    // and generated SQL remains mandatory. Anything more complex requires a separate review/apply.
    public static bool IsAdditive(MigrationOperation operation) => operation switch
    {
        CreateTableOperation table => Public(table.Schema) && table.CheckConstraints.Count == 0
            && table.ForeignKeys.Count == 0 && table.UniqueConstraints.Count == 0
            && table.Columns.Count > 0 && table.Columns.All(c => Column(c, needsNullable: false)),
        AddColumnOperation column => Public(column.Schema) && Column(column, needsNullable: true),
        CreateIndexOperation index => Public(index.Schema) && !index.IsUnique
            && index.Filter is null && index.Columns.Length > 0 && !index.GetAnnotations().Any(),
        _ => false
    };

    private static bool Column(AddColumnOperation column, bool needsNullable) =>
        (!needsNullable || column.IsNullable) && column.DefaultValueSql is null &&
        column.ComputedColumnSql is null && column.DefaultValue is null && column.Collation is null
        && !column.GetAnnotations().Any() && !column.IsDestructiveChange;

    private static bool Public(string? schema) => schema is null or "public";
    private static string Required(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value
            ? value : throw new InvalidOperationException();
    private static int Denied(string reason)
    {
        Console.Error.WriteLine("Migration stopped: " + reason);
        return 2;
    }
}
