using System.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using OpenIddict.Abstractions;
using YSuper_BE.Data;
using YSuper_BE.Modules.Identity;
using static OpenIddict.Abstractions.OpenIddictConstants;

// Standalone owner-only tooling. Never load in the web host, Docker image, or HTTP routes.
const string ClientId = "ysuper-web-dev";
const string Callback = "https://ysuper-fe-dev.vercel.app/api/auth-callback";
const string DevHost = "ep-flat-heart-brsjan71.c-6.ap-southeast-1.aws.neon.tech";
const string Approval = "APPLY YSuperApp/YSuper/dev/ysuper Customer ysuper-web-dev";
string[] prior = ["20261226022637_InitialCreate", "20261228082752_IdentityFoundation", "20261229010000_IdentityMailboxOutbox"];
string[] reviewedBaseline = [..prior, "20261229023000_IdentityWebSessionVault", "20261230094000_MiniAppSsoGrantStore", "20261231090000_NotificationInbox"];
string[] permissions = [Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
    Permissions.GrantTypes.AuthorizationCode, Permissions.GrantTypes.RefreshToken, Permissions.ResponseTypes.Code,
    Permissions.Prefixes.Scope + IdentityAccessPolicy.ReadProfile];
string[] requirements = [Requirements.Features.ProofKeyForCodeExchange];

if (args.Length != 1 || args[0] is not ("plan" or "apply" or "fixture-apply" or "release-plan" or "release-apply" or "release-fixture-plan" or "release-fixture-apply"))
    return Deny("usage", 2);
var command = args[0];
var target = Environment.GetEnvironmentVariable("YSUPER_WEB_SEED_TARGET");
var actions = Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true";
var ci = actions && target == "ci";
var release = command is "release-plan" or "release-apply";
var releaseFixture = command is "release-fixture-plan" or "release-fixture-apply";
var releaseTarget = release || releaseFixture;
var sha = Environment.GetEnvironmentVariable("GITHUB_SHA");
if (release)
{
    // This executable receives the existing bounded credential only from an
    // independently reviewed, exact-SHA protected DEV release step.
    if (!actions || target != "dev-release" ||
        Environment.GetEnvironmentVariable("GITHUB_REPOSITORY") != "YSuperApp/YSuper-BE" ||
        Environment.GetEnvironmentVariable("GITHUB_EVENT_NAME") != "push" ||
        Environment.GetEnvironmentVariable("GITHUB_REF") != "refs/heads/dev" ||
        Environment.GetEnvironmentVariable("GITHUB_REF_PROTECTED") != "true" ||
        sha is not { Length: 40 } || !sha.All(Uri.IsHexDigit) ||
        Environment.GetEnvironmentVariable("YSUPER_WEB_SEED_APPROVED_SHA") != sha ||
        (command == "release-apply" && Environment.GetEnvironmentVariable("YSUPER_WEB_SEED_APPLY_SHA") != sha))
        return Deny("release-target", 2);
}
else if (releaseFixture)
{
    if (!actions || target != "ci-release") return Deny("release-fixture-target", 2);
}
else
{
    if ((!ci && (actions || target != "dev")) || (command == "fixture-apply" && !ci) || (command == "apply" && ci))
        return Deny("target", 2);
    if (!ci && (Console.IsInputRedirected || Console.IsOutputRedirected || Console.IsErrorRedirected ||
        string.IsNullOrEmpty(Environment.GetEnvironmentVariable("TERM")) || Environment.GetEnvironmentVariable("TERM") == "dumb"))
        return Deny("noninteractive", 2);
}
if (command == "apply")
{
    Console.WriteLine("Run plan first; independently approve the reviewed exact seed. No users or memberships are created.");
    Console.WriteLine($"To create missing entries only, type: {Approval}");
    if (Console.ReadLine() != Approval) return Deny("cancelled", 2);
}
using var cancellation = new CancellationTokenSource(TimeSpan.FromMinutes(1));
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cancellation.Cancel(); };
var ct = cancellation.Token;
try
{
    NpgsqlConnectionStringBuilder cs;
    if (releaseTarget)
    {
        var credential = Environment.GetEnvironmentVariable("YSUPER_MIGRATION_CONNECTION");
        if (string.IsNullOrWhiteSpace(credential)) return Deny("missing-credential", 2);
        cs = new NpgsqlConnectionStringBuilder(credential);
        if (cs.Host != (releaseFixture ? "127.0.0.1" : DevHost) ||
            cs.Database != "ysuper" || cs.Username != "ysuper_schema_migrator" || cs.Port != 5432 ||
            cs.SslMode != (releaseFixture ? SslMode.Disable : SslMode.VerifyFull) ||
            string.IsNullOrWhiteSpace(cs.Password))
            return Deny("connection-target-or-tls", 2);
    }
    else
    {
        var password = ci ? "fixture_only_password" : Environment.GetEnvironmentVariable("YSUPER_WEB_SEED_MIGRATOR_PASSWORD");
        if (string.IsNullOrWhiteSpace(password)) return Deny("missing-credential", 2);
        cs = new NpgsqlConnectionStringBuilder
        {
            Host = ci ? "127.0.0.1" : DevHost, Port = 5432, Database = ci ? "ysuper_ci" : "ysuper",
            Username = ci ? "ysuper_ci" : "ysuper_migrator", Password = password,
            SslMode = ci ? SslMode.Disable : SslMode.VerifyFull
        };
    }
    cs.SearchPath = "public";
    cs.Pooling = false;
    cs.Multiplexing = false;
    cs.Timeout = 10;
    cs.CommandTimeout = 15;
    cs.IncludeErrorDetail = false;
    cs.LogParameters = false;
    cs.ApplicationName = "YSuper DEV web identity seed";
    var services = new ServiceCollection();
    services.AddLogging(); // No logging providers, sensitive data logging, certificate or token handlers.
    services.AddDbContext<AppDbContext>(o => { o.UseNpgsql(cs.ConnectionString); o.UseOpenIddict(); });
    services.AddIdentityFoundation();
    await using var provider = services.BuildServiceProvider();
    await using var scope = provider.CreateAsyncScope();
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    var roles = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole<Guid>>>();
    var clients = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
    await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
    if (command is "plan" or "release-plan" or "release-fixture-plan")
        await db.Database.ExecuteSqlRawAsync("SET TRANSACTION READ ONLY", ct);
    await db.Database.ExecuteSqlRawAsync("SET LOCAL lock_timeout = '5s'", ct);
    await db.Database.ExecuteSqlRawAsync("SET LOCAL statement_timeout = '15s'", ct);
    var identity = await db.Database.SqlQueryRaw<string>("SELECT current_database() || ':' || current_user AS \"Value\"").SingleAsync(ct);
    if (identity != (ci ? "ysuper_ci:ysuper_ci" : releaseTarget ? "ysuper:ysuper_schema_migrator" : "ysuper:ysuper_migrator")) return Deny("target", 2);
    if (releaseTarget)
    {
        var bounded = await db.Database.SqlQueryRaw<bool>("""
            SELECT current_user=session_user AND r.rolcanlogin AND
                NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
                AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid)
                AND (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid
                     WHERE n.nspname='public' AND c.relkind='r' AND c.relowner=r.oid)=22
                AND EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid
                     WHERE n.nspname='public' AND c.relname='MiniAppSsoGrants' AND c.relkind='r' AND c.relowner=r.oid)
                AND (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid
                     WHERE n.nspname='public' AND c.relname IN ('NotificationInbox','NotificationPreferences') AND c.relkind='r' AND c.relowner=r.oid)=2 AS "Value"
            FROM pg_roles r WHERE r.rolname=current_user
            """).SingleAsync(ct);
        if (!bounded) return Deny("overprivileged-or-wrong-owner", 2);
        var locked = await db.Database.SqlQueryRaw<bool>("SELECT pg_try_advisory_xact_lock(20261229,27001) AS \"Value\"").SingleAsync(ct);
        if (!locked) return Deny("migration-running", 2);
    }
    var complete = db.Database.GetMigrations().ToArray();
    if (!complete.Take(reviewedBaseline.Length).SequenceEqual(reviewedBaseline)) return Deny("migration-history", 2);
    var migrations = (await db.Database.GetAppliedMigrationsAsync(ct)).ToArray();
    if (!migrations.SequenceEqual(complete) && !(ci && migrations.SequenceEqual(prior))) return Deny("migration-history", 2);
    // Serialize cooperating seed executions. Serializable isolation, unique constraints and one transaction
    // also fail closed against competing owner changes. No automatic retry after a conflict.
    await db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_xact_lock(440022, 1)", ct);
    var role = await roles.FindByNameAsync(IdentityAccessPolicy.Customer);
    if (role is not null && (role.Name != IdentityAccessPolicy.Customer || role.NormalizedName != "CUSTOMER" ||
        (await roles.GetClaimsAsync(role)).Count != 0)) return Deny("role-mismatch", 1);
    var app = await clients.FindByClientIdAsync(ClientId, ct);
    if (app is not null && !await Matches(app)) return Deny("client-mismatch", 1);
    // Compare BOTH rows before creating either. An existing unexpected row is never updated or deleted.
    if (releaseTarget)
    {
        var empty = await db.Database.SqlQueryRaw<bool>("""
            SELECT NOT EXISTS(SELECT 1 FROM "AspNetUsers") AND
                NOT EXISTS(SELECT 1 FROM "AspNetUserRoles") AND
                NOT EXISTS(SELECT 1 FROM "OpenIddictTokens") AND
                NOT EXISTS(SELECT 1 FROM "OpenIddictAuthorizations") AND
                NOT EXISTS(SELECT 1 FROM "AspNetRoles" WHERE "NormalizedName" IS DISTINCT FROM 'CUSTOMER') AND
                NOT EXISTS(SELECT 1 FROM "OpenIddictApplications" WHERE "ClientId" IS DISTINCT FROM 'ysuper-web-dev') AS "Value"
            """).SingleAsync(ct);
        if (!empty) return Deny("unexpected-identity-data", 1);
    }
    if (command is "plan" or "release-plan" or "release-fixture-plan")
    {
        await tx.RollbackAsync(ct);
        Console.WriteLine($"outcome=plan role={(role is null ? "missing" : "match")} client={(app is null ? "missing" : "match")}");
        return 0;
    }
    bool roleCreated = role is null, clientCreated = app is null;
    if (roleCreated)
    {
        role = new IdentityRole<Guid> { Id = Guid.NewGuid(), Name = IdentityAccessPolicy.Customer };
        if (!(await roles.CreateAsync(role)).Succeeded || role.NormalizedName != "CUSTOMER") return Deny("role-create-rejected", 1);
    }
    if (clientCreated)
    {
        var descriptor = new OpenIddictApplicationDescriptor
        {
            ApplicationType = ApplicationTypes.Web, ClientId = ClientId, ClientType = ClientTypes.Public,
            ConsentType = ConsentTypes.Explicit, RedirectUris = { new Uri(Callback) }
        };
        descriptor.Permissions.UnionWith(permissions);
        descriptor.Requirements.UnionWith(requirements);
        app = await clients.CreateAsync(descriptor, ct);
        if (!await Matches(app)) return Deny("created-client-mismatch", 1);
    }
    await tx.CommitAsync(ct);
    Console.WriteLine($"outcome=applied role={(roleCreated ? "created" : "match")} client={(clientCreated ? "created" : "match")}");
    return 0;

    async Task<bool> Matches(object existing)
    {
        var d = new OpenIddictApplicationDescriptor();
        await clients.PopulateAsync(d, existing, ct);
        return d.ApplicationType == ApplicationTypes.Web && d.ClientId == ClientId && d.ClientType == ClientTypes.Public &&
            d.ConsentType == ConsentTypes.Explicit && string.IsNullOrEmpty(d.ClientSecret) && d.JsonWebKeySet is null &&
            string.IsNullOrEmpty(d.DisplayName) && d.DisplayNames.Count == 0 && d.Properties.Count == 0 && d.Settings.Count == 0 &&
            d.RedirectUris.Count == 1 && d.RedirectUris.Single().OriginalString == Callback && d.PostLogoutRedirectUris.Count == 0 &&
            d.Permissions.SetEquals(permissions) && d.Requirements.SetEquals(requirements);
    }
}
catch (Exception)
{
    // Do not reveal connection strings, provider exceptions, client secrets or SQL values.
    return Deny("failed-or-commit-uncertain", 1);
}

static int Deny(string outcome, int code)
{
    Console.WriteLine("outcome=" + outcome);
    return code;
}
