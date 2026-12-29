using System.Security.Claims;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using OpenIddict.Validation.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

// CI compatibility spike ONLY. This project is excluded from the real backend and Docker publish.
// Fixed loopback database and listener; no cloud configuration, public auth or real email.
if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
    Environment.GetEnvironmentVariable("YSUPER_IDENTITY_SPIKE") != "true")
    throw new InvalidOperationException("Identity spike runs only in isolated CI.");
var password = Environment.GetEnvironmentVariable("FIXTURE_PASSWORD") ??
    throw new InvalidOperationException("Missing generated CI fixture password.");
const string issuer = "http://127.0.0.1:5298/";
const string clientId = "ysuper-ci";
const string redirect = "http://127.0.0.1:5299/callback";
const string origin = "http://127.0.0.1:5298";
const string scheme = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme;
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(origin);
builder.Logging.ClearProviders(); // No credential, token, or identity logging even in fixture.
builder.Services.AddDbContext<SpikeDbContext>(options =>
{
    options.UseNpgsql("Host=127.0.0.1;Port=5432;Database=ysuper_identity_ci;Username=ysuper_ci;Password=fixture_only_password");
    options.UseOpenIddict();
});
builder.Services.AddIdentity<SpikeUser, IdentityRole<Guid>>(options =>
{
    options.User.RequireUniqueEmail = true;
    options.SignIn.RequireConfirmedEmail = true;
    options.Password.RequiredLength = 12;
    options.Lockout.MaxFailedAccessAttempts = 5;
    options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
    options.Lockout.AllowedForNewUsers = true;
}).AddEntityFrameworkStores<SpikeDbContext>().AddDefaultTokenProviders();
builder.Services.ConfigureApplicationCookie(options =>
{
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Lax;
    // HTTP/loopback only for isolated fixture. Cloud MUST use Secure=Always + HTTPS.
    options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
    options.SlidingExpiration = false;
    options.ExpireTimeSpan = TimeSpan.FromMinutes(15);
});
builder.Services.AddOpenIddict()
    .AddCore(options => options.UseEntityFrameworkCore().UseDbContext<SpikeDbContext>())
    .AddServer(options =>
    {
        options.SetIssuer(new Uri(issuer))
            .SetAuthorizationEndpointUris("connect/authorize")
            .SetTokenEndpointUris("connect/token")
            .AllowAuthorizationCodeFlow()
            .RequireProofKeyForCodeExchange()
            .SetAccessTokenLifetime(TimeSpan.FromMinutes(15))
            .SetAuthorizationCodeLifetime(TimeSpan.FromMinutes(2))
            .RegisterScopes("profile.read")
            .AddEphemeralEncryptionKey()
            .AddEphemeralSigningKey();
        options.UseAspNetCore()
            .DisableTransportSecurityRequirement() // fixture loopback only
            .EnableAuthorizationEndpointPassthrough()
            .EnableTokenEndpointPassthrough();
    })
    .AddValidation(options =>
    {
        options.UseLocalServer();
        options.UseAspNetCore();
        options.AddAudiences("ysuper-api");
        options.EnableTokenEntryValidation();
    });
builder.Services.AddAuthorization(options => options.AddPolicy("FixtureProfile", policy =>
{
    policy.AddAuthenticationSchemes(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
    policy.RequireAuthenticatedUser();
    policy.RequireAssertion(context => context.User.HasScope("profile.read"));
}));
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
await using (var scope = app.Services.CreateAsyncScope())
{
    var db = scope.ServiceProvider.GetRequiredService<SpikeDbContext>();
    await db.Database.EnsureCreatedAsync(); // disposable CI PostgreSQL only: NOT a cloud migration.
    var users = scope.ServiceProvider.GetRequiredService<UserManager<SpikeUser>>();
    foreach (var (email, confirmed, disabled) in new[]
    {
        ("verified-a@example.invalid", true, false),
        ("verified-b@example.invalid", true, false),
        ("unverified@example.invalid", false, false),
        ("disabled@example.invalid", true, true)
    })
    {
        var user = new SpikeUser { Id = Guid.NewGuid(), UserName = email, Email = email,
            EmailConfirmed = confirmed, Disabled = disabled };
        if (!(await users.CreateAsync(user, password)).Succeeded || user.PasswordHash == password ||
            string.IsNullOrEmpty(user.PasswordHash))
            throw new InvalidOperationException("Fixture Identity creation/hash failed.");
    }
    var duplicate = new SpikeUser { Id = Guid.NewGuid(), UserName = "verified-a-copy", Email = "VERIFIED-A@example.invalid" };
    if ((await users.CreateAsync(duplicate, password)).Succeeded)
        throw new InvalidOperationException("Duplicate normalized email accepted.");
    var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
    await manager.CreateAsync(new OpenIddictApplicationDescriptor
    {
        ClientId = clientId,
        ClientType = ClientTypes.Public,
        ConsentType = ConsentTypes.Implicit,
        RedirectUris = { new Uri(redirect) },
        Permissions =
        {
            Permissions.Endpoints.Authorization, Permissions.Endpoints.Token,
            Permissions.GrantTypes.AuthorizationCode, Permissions.ResponseTypes.Code,
            Permissions.Prefixes.Scope + "profile.read"
        },
        Requirements = { Requirements.Features.ProofKeyForCodeExchange }
    });
}
app.MapGet("/fixture/alive", () => Results.Ok()).AllowAnonymous();
app.MapPost("/fixture/login", async (FixtureLogin request, UserManager<SpikeUser> users, SignInManager<SpikeUser> signIn) =>
{
    var user = await users.FindByEmailAsync(request.Email);
    if (user is null || user.Disabled) return Results.Unauthorized();
    var result = await signIn.PasswordSignInAsync(user, request.Password, isPersistent: false, lockoutOnFailure: true);
    return result.Succeeded ? Results.NoContent() : Results.Unauthorized();
});
app.MapGet("/connect/authorize", async (HttpContext http, UserManager<SpikeUser> users) =>
{
    var request = http.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("Missing OIDC request.");
    var cookie = await http.AuthenticateAsync(IdentityConstants.ApplicationScheme);
    if (!cookie.Succeeded || cookie.Principal is null) return Results.Unauthorized();
    var user = await users.GetUserAsync(cookie.Principal);
    if (user is null || !user.EmailConfirmed || user.Disabled) return Results.Unauthorized();
    var identity = new ClaimsIdentity(scheme, Claims.Name, Claims.Role);
    identity.SetClaim(Claims.Subject, user.Id.ToString("D"));
    identity.SetScopes(request.GetScopes());
    identity.SetResources("ysuper-api");
    return Results.SignIn(new ClaimsPrincipal(identity), authenticationScheme: scheme);
});
app.MapPost("/connect/token", async (HttpContext http, UserManager<SpikeUser> users) =>
{
    var request = http.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("Missing OIDC request.");
    if (!request.IsAuthorizationCodeGrantType()) return Results.BadRequest();
    var authentication = await http.AuthenticateAsync(scheme);
    var principal = authentication.Principal;
    var subject = principal?.GetClaim(Claims.Subject);
    var user = subject is null ? null : await users.FindByIdAsync(subject);
    if (principal is null || user is null || user.Disabled || !user.EmailConfirmed)
        return Results.Forbid(authenticationSchemes: [scheme]);
    return Results.SignIn(principal, authenticationScheme: scheme);
});
app.MapGet("/fixture/me", (ClaimsPrincipal user, HttpContext http) =>
{
    http.Response.Headers.CacheControl = "no-store";
    return Results.Ok(new { subject = user.GetClaim(Claims.Subject) });
}).RequireAuthorization("FixtureProfile");
await app.RunAsync();

sealed record FixtureLogin(string Email, string Password);
sealed class SpikeUser : IdentityUser<Guid>
{
    public bool Disabled { get; set; }
}
sealed class SpikeDbContext(DbContextOptions<SpikeDbContext> options)
    : IdentityDbContext<SpikeUser, IdentityRole<Guid>, Guid>(options)
{
    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        builder.Entity<SpikeUser>().HasIndex(user => user.NormalizedEmail).IsUnique();
    }
}
