using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.EntityFrameworkCore;
using YSuper_BE.Data;
using YSuper_BE.Health;
using YSuper_BE.Infrastructure.Migrations;
using YSuper_BE.Modules.Identity;
using YSuper_BE.Modules.MiniApps;

if (args.Contains("--migrate", StringComparer.Ordinal) || args.Contains("--migrate-check", StringComparer.Ordinal))
{
    Environment.ExitCode = args.Length == 1 ? await MigrationRunner.RunAsync(checkOnly: args[0] == "--migrate-check") : 2;
    return;
}

var builder = WebApplication.CreateBuilder(args);

var connectionString = builder.Configuration.GetConnectionString("DefaultConnection");
if (string.IsNullOrWhiteSpace(connectionString))
    throw new InvalidOperationException("Configure ConnectionStrings:DefaultConnection for PostgreSQL.");

var allowedOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>() ?? [];
foreach (var origin in allowedOrigins)
{
    if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri) ||
        !string.IsNullOrEmpty(uri.UserInfo) ||
        !string.Equals(origin, uri.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal) ||
        (uri.Scheme != Uri.UriSchemeHttps &&
         !(builder.Environment.IsDevelopment() && uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)))
        throw new InvalidOperationException("Configure exact HTTPS Cors:AllowedOrigins, or loopback HTTP for local development.");
}


builder.Services.AddControllers();
builder.Services.AddOpenApi();
builder.Services.AddProblemDetails();
builder.Services.AddDbContext<AppDbContext>(options =>
{
    options.UseNpgsql(connectionString);
    options.UseOpenIddict();
});
builder.Services.AddIdentityFoundation();
var renderFreeEdge = RenderFreeDevEdge.Load(builder.Configuration);
using var identityRuntime = IdentityRuntime.Load(builder.Configuration);
using var miniAppBridge = DevMiniAppBridgeOptions.Load(builder.Configuration,renderFreeEdge is not null,identityRuntime?.UserFlows,identityRuntime?.WebVault is not null);
identityRuntime?.Register(builder.Services);
if (identityRuntime?.UserFlows is not null)
{
    builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
    builder.Logging.AddFilter("Microsoft.AspNetCore.Authentication", LogLevel.Warning);
    builder.Logging.AddFilter("OpenIddict", LogLevel.Warning);
    builder.Logging.AddFilter("Microsoft.EntityFrameworkCore.Database.Command", LogLevel.Warning);
}
builder.Services.AddHealthChecks()
    .AddCheck<DatabaseHealthCheck>("postgresql", tags: ["ready"], timeout: TimeSpan.FromSeconds(5));
builder.Services.AddCors(options => options.AddPolicy("Frontend", policy =>
    policy.WithOrigins(allowedOrigins)
        .AllowAnyHeader()
        .AllowAnyMethod()));

var app = builder.Build();

renderFreeEdge?.Apply(app); // Explicit DEV-only provider edge, before OIDC scheme checks.
identityRuntime?.ApplyTransportBoundary(app); // Before HTTPS handling and authentication.
app.UseExceptionHandler();
app.UseStatusCodePages();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

else
{
    app.UseHsts();
    app.UseHttpsRedirection();
}

app.UseCors("Frontend");
if (identityRuntime is not null)
{
    app.UseAuthentication();
    app.UseAuthorization();
}
identityRuntime?.MapUserFlows(app);
// G3 hosted DEV UAT passed. Expose only public disabled catalog on the verified DEV host.
// Actual launch and SSO remain disabled; no new runtime credentials or data privileges.
if (renderFreeEdge is not null && identityRuntime is not null)
    app.MapDisabledMiniAppCatalog(miniAppBridge is not null);
if (miniAppBridge is not null) DevMiniAppBridge.Map(app,miniAppBridge);
app.MapControllers();
var revision = Environment.GetEnvironmentVariable("RENDER_GIT_COMMIT") ??
    Environment.GetEnvironmentVariable("YSUPER_RELEASE_SHA");
if (revision is { Length: 40 } && revision.All(Uri.IsHexDigit))
    app.Use(async (ctx, next) =>
    {
        if (ctx.Request.Path == "/health/ready")
            ctx.Response.Headers["X-YSuper-Revision"] = revision;
        await next(ctx);
    });
app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false });
app.MapHealthChecks("/health/ready", new HealthCheckOptions { Predicate = check => check.Tags.Contains("ready") });

app.Run();
