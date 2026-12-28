using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using OpenIddict.Validation.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;
using YSuper_BE.Data;
using YSuper_BE.Modules.Identity;
using YSuper_BE.Modules.Users;

// Uses the migrated PostgreSQL CI service, actual Identity/domain stores and OpenIddict 7.10.1.
// No external networking, cloud connection string, live account, or settings switch.
if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true")
    throw new InvalidOperationException("HTTPS wire fixture is CI-only.");
const string origin = "https://127.0.0.1:5298";
const string redirect = "https://127.0.0.1:5299/callback";
const string clientId = "ysuper-wire-fixture";
const string foreignClient = "ysuper-wire-foreign-fixture";
const string deviceCookie = "__Host-ysuper-wire-device";
const string cookie = "ysuper-wire-cookie";
const string server = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme;
const string validation = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;
var prefix = "wire-" + Guid.NewGuid().ToString("N");
var emailA = prefix + "-a@example.invalid";
var emailB = prefix + "-b@example.invalid";
var emailAdmin = prefix + "-admin@example.invalid";
var emailMissing = prefix + "-missing-role@example.invalid";
var emailSystem = prefix + "-system@example.invalid";
var createdRoles=new List<Guid>();
var wireAudit=new WireAuditSink();
var commitFault=new WireCommitFault();
VerifyLimiter();
var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)) + "Aa1!";
var newPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)) + "Bb2!";
var mailbox = new WireMailbox();
using var rsa = RSA.Create(2048);
var request = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
var san = new SubjectAlternativeNameBuilder();
san.AddIpAddress(IPAddress.Loopback);
request.CertificateExtensions.Add(san.Build());
request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
using var tls = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(2));
var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [], EnvironmentName = "CI" });
builder.Logging.ClearProviders(); // Only explicit PASS labels and in-memory low-cardinality audit.
builder.Logging.AddProvider(wireAudit);
builder.WebHost.ConfigureKestrel(o =>
{
    o.Listen(IPAddress.Loopback,5298,listen => listen.UseHttps(tls));
    o.Limits.MaxRequestBodySize = 16 * 1024;
});
builder.Services.AddDbContext<AppDbContext>(o =>
{
    o.UseNpgsql("Host=127.0.0.1;Port=5432;Database=ysuper_ci;Username=ysuper_ci;Password=fixture_only_password");
    o.UseOpenIddict();
});
builder.Services.AddIdentityFoundation();
builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
new IdentityBuilder(typeof(ApplicationUser), builder.Services).AddDefaultTokenProviders();
builder.Services.AddSingleton<IAccountVerificationMailbox>(mailbox);
builder.Services.AddSingleton<CredentialDummyHash>();
builder.Services.AddScoped<CredentialLoginService>();
builder.Services.AddScoped<AccountVerificationService>();
builder.Services.AddScoped<SessionTokenBindingService>();
builder.Services.AddScoped<IdentityAccessPolicy>();
builder.Services.AddScoped<IdentitySecurityAudit>();
builder.Services.AddSingleton(LoginThrottlePolicy.DevCandidate);
builder.Services.AddSingleton<LoginAttemptLimiter>();
builder.Services.AddSingleton<LoginDeviceProof>();
builder.Services.AddAntiforgery(o =>
{
    o.HeaderName = "X-CSRF-TOKEN";
    o.Cookie.Name = "__Host-ysuper-wire-csrf";
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    o.Cookie.HttpOnly = true;
    o.Cookie.SameSite = SameSiteMode.Strict;
});
builder.Services.AddAuthentication().AddCookie(cookie, o =>
{
    o.Cookie.Name = "__Host-ysuper-wire";
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    o.Cookie.HttpOnly = true;
    o.Cookie.SameSite = SameSiteMode.Lax;
    o.Cookie.Path = "/";
    o.ExpireTimeSpan = TimeSpan.FromMinutes(15);
    o.SlidingExpiration = false;
    o.Events.OnRedirectToLogin = c => { c.Response.StatusCode = 401; return Task.CompletedTask; };
    o.Events.OnRedirectToAccessDenied = c => { c.Response.StatusCode = 403; return Task.CompletedTask; };
});
builder.Services.AddAuthorization(o =>
{
    // Provider authentication and audience/grant/token validation are required even for a marker.
    // Endpoint operations then enforce scope AND authoritative DB role under the account lock.
    o.AddPolicy("bound-user",policy=>{ policy.AddAuthenticationSchemes(validation); policy.RequireAuthenticatedUser(); });
});
builder.Services.AddOpenIddict().AddServer(o =>
{
    o.SetIssuer(new Uri(origin+"/"))
        .SetAuthorizationEndpointUris("connect/authorize")
        .SetTokenEndpointUris("connect/token")
        .AllowAuthorizationCodeFlow().AllowRefreshTokenFlow()
        .RequireProofKeyForCodeExchange()
        .SetAuthorizationCodeLifetime(TimeSpan.FromMinutes(2))
        .SetAccessTokenLifetime(IdentityRuntime.AccessLifetime)
        .SetIdentityTokenLifetime(IdentityRuntime.AccessLifetime)
        .SetRefreshTokenLifetime(IdentityRuntime.RefreshLifetime)
        .DisableSlidingRefreshTokenExpiration()
        .SetRefreshTokenReuseLeeway(TimeSpan.Zero)
        .RegisterScopes(IdentityAccessPolicy.ReadProfile,IdentityAccessPolicy.WriteProfile,IdentityAccessPolicy.ReadAdmin)
        .AddEphemeralSigningKey().AddEphemeralEncryptionKey();
    // Real HTTPS, no DisableTransportSecurityRequirement.
    o.UseAspNetCore().EnableAuthorizationEndpointPassthrough().EnableTokenEndpointPassthrough();
}).AddValidation(o =>
{
    o.UseLocalServer(); o.UseAspNetCore();
    o.AddAudiences(IdentityRuntime.Audience);
    o.EnableTokenEntryValidation(); o.EnableAuthorizationEntryValidation();
});
await using var app = builder.Build();
app.Use(async (http,next) =>
{
    // No cache, no referrer leaks; exact local HTTPS host only.
    http.Response.Headers.CacheControl = "no-store";
    http.Response.Headers.Pragma = "no-cache";
    http.Response.Headers["Referrer-Policy"] = "no-referrer";
    if (!http.Request.IsHttps || http.Request.Host != new HostString("127.0.0.1",5298))
    { http.Response.StatusCode = 400; return; }
    await next();
});
app.UseAuthentication(); app.UseAuthorization();

async Task<T> With<T>(Func<IServiceProvider,Task<T>> work)
{
    await using var scope = app.Services.CreateAsyncScope();
    return await work(scope.ServiceProvider);
}
var users = await With(async sp =>
{
    var manager = sp.GetRequiredService<UserManager<ApplicationUser>>();
    var ids = new List<Guid>();
    var roles=sp.GetRequiredService<RoleManager<IdentityRole<Guid>>>();
    foreach(var name in new[]{IdentityAccessPolicy.Customer,IdentityAccessPolicy.Admin,IdentityAccessPolicy.System})
    {
        if(await roles.RoleExistsAsync(name)) throw new InvalidOperationException("Unexpected fixture role already present.");
        var role=new IdentityRole<Guid>{Id=Guid.NewGuid(),Name=name};
        Check((await roles.CreateAsync(role)).Succeeded,"synthetic role created");
        createdRoles.Add(role.Id);
    }
    foreach (var (email,name,roleName) in new (string,string,string?)[] {
        (emailA,"Fixture A",IdentityAccessPolicy.Customer),(emailB,"Fixture B",IdentityAccessPolicy.Customer),
        (emailAdmin,"Fixture Admin",IdentityAccessPolicy.Admin),(emailMissing,"Fixture No Role",null),
        (emailSystem,"Fixture Human System",IdentityAccessPolicy.System)})
    {
        var user = new ApplicationUser { Id=Guid.NewGuid(), Email=email, UserName=email,
            EmailConfirmed=true, Profile=new UserProfile { DisplayName=name } };
        Check((await manager.CreateAsync(user,password)).Succeeded, "confirmed synthetic user created");
        ids.Add(user.Id);
        if(roleName is not null) Check((await manager.AddToRoleAsync(user,roleName)).Succeeded,"fixture authoritative role assigned");
    }
    var clients = sp.GetRequiredService<IOpenIddictApplicationManager>();
    foreach(var fixtureClient in new[]{clientId,foreignClient})
    await clients.CreateAsync(new OpenIddictApplicationDescriptor
    {
        ClientId=fixtureClient, ClientType=ClientTypes.Public, ConsentType=ConsentTypes.Implicit,
        RedirectUris={new Uri(redirect)},
        Permissions={Permissions.Endpoints.Authorization,Permissions.Endpoints.Token,
            Permissions.GrantTypes.AuthorizationCode,Permissions.GrantTypes.RefreshToken,
            Permissions.ResponseTypes.Code,Permissions.Prefixes.Scope+IdentityAccessPolicy.ReadProfile,
            Permissions.Prefixes.Scope+IdentityAccessPolicy.WriteProfile,Permissions.Prefixes.Scope+IdentityAccessPolicy.ReadAdmin},
        Requirements={Requirements.Features.ProofKeyForCodeExchange}
    });
    return ids.ToArray();
});
app.MapGet("/fixture/csrf", (HttpContext http, IAntiforgery anti,LoginDeviceProof devices) =>
{
    if(devices.Read(http.Request.Cookies[deviceCookie]) is null)
        http.Response.Cookies.Append(deviceCookie,devices.Issue(),new CookieOptions {
            Secure=true,HttpOnly=true,SameSite=SameSiteMode.Strict,Path="/",MaxAge=TimeSpan.FromDays(1) });
    return Results.Ok(new { csrf=anti.GetAndStoreTokens(http).RequestToken });
});
app.MapPost("/fixture/login/{kind}", async (HttpContext http,string kind, LoginRequest input, IAntiforgery anti,
    CredentialLoginService credentials, SessionTokenBindingService binding, LoginAttemptLimiter limiter,
    LoginDeviceProof devices, ILookupNormalizer normalizer, IdentitySecurityAudit audit) =>
{
    if (!SameOrigin(http) || !await anti.IsRequestValidAsync(http))
    { audit.Record(SecurityEvent.Login,SecurityOutcome.Invalid); return Results.BadRequest(); }
    // Server chooses from two explicit fixture clients. The foreign client exists only to test wrong audience.
    string? selected=kind switch { "primary"=>clientId,"foreign"=>foreignClient,_=>null };
    if(selected is null) return Results.NotFound();
    var device=devices.Read(http.Request.Cookies[deviceCookie]);
    var email=input.Email?.Trim();
    var normalized=email is not null && email.Length<=254 ? normalizer.NormalizeEmail(email) : null;
    if(!limiter.TryAcquire(http.Connection.RemoteIpAddress,device??Guid.Empty,normalized))
    { 
        audit.Record(SecurityEvent.Login,SecurityOutcome.Throttled);
        http.Response.Headers["Retry-After"]="60";
        return Results.StatusCode(429);
    }
    var credential=await credentials.LoginAsync(input.Email,input.Password,selected,"HTTPS CI device",http.RequestAborted);
    if (credential is null) { audit.Record(SecurityEvent.Login,SecurityOutcome.Rejected); return Results.Unauthorized(); }
    var principal=await binding.FromCredentialAsync(credential,http.RequestAborted);
    if (principal is null) { audit.Record(SecurityEvent.Login,SecurityOutcome.Rejected); return Results.Unauthorized(); }
    await http.SignInAsync(cookie,principal,new AuthenticationProperties { IsPersistent=false });
    audit.Record(SecurityEvent.Login,SecurityOutcome.Allowed);
    return Results.NoContent();
});
app.MapMethods("/connect/authorize",new[]{"GET","POST"},async (HttpContext http, AppDbContext db,
    SessionTokenBindingService binding, IdentityAccessPolicy access, IAntiforgery anti, IdentitySecurityAudit audit) =>
{
    var oidc=http.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("Missing validated request.");
    if ((oidc.ClientId!=clientId && oidc.ClientId!=foreignClient) || oidc.RedirectUri!=redirect || oidc.CodeChallengeMethod!="S256"
        || string.IsNullOrEmpty(oidc.State) || string.IsNullOrEmpty(oidc.Nonce) || !oidc.GetScopes().Contains(Scopes.OpenId))
    { audit.Record(SecurityEvent.Consent,SecurityOutcome.Invalid); await Reject(http,Errors.InvalidRequest); return; }
    var authenticated=await http.AuthenticateAsync(cookie);
    if (!authenticated.Succeeded || authenticated.Principal is null)
    { http.Response.StatusCode=401; return; }
    http.User=authenticated.Principal; // bind antiforgery proof to the authenticated cookie subject
    if(HttpMethods.IsGet(http.Request.Method))
    {
        // GET must not bind a grant or issue any code; fixture implicit consent is only a POST.
        await Results.Ok(new { csrf=anti.GetAndStoreTokens(http).RequestToken }).ExecuteAsync(http);
        return;
    }
    if(!SameOrigin(http) || !await anti.IsRequestValidAsync(http))
    { audit.Record(SecurityEvent.Consent,SecurityOutcome.Invalid); await Reject(http,Errors.InvalidRequest); return; }
    await using var tx=await db.Database.BeginTransactionAsync(http.RequestAborted);
    if(await binding.LockAndValidateAsync(authenticated.Principal,oidc.ClientId,false,http.RequestAborted) is null ||
        !await access.CanIssueAsync(authenticated.Principal,oidc.GetScopes(),http.RequestAborted))
    { audit.Record(SecurityEvent.Consent,SecurityOutcome.Rejected); await Reject(http,Errors.AccessDenied); return; }
    var principal=await binding.BindNewGrantAsync(authenticated.Principal,oidc.ClientId!,oidc.GetScopes(),http.RequestAborted);
    if (principal is null) { audit.Record(SecurityEvent.Consent,SecurityOutcome.Rejected); await Reject(http,Errors.AccessDenied); return; }
    // CI-only registered alternate resource; never issue such a token on the real host.
    if(oidc.ClientId==foreignClient) principal.SetResources("ysuper-wire-foreign-api");
    var committed=await SignInAndCommit(http,principal,tx,commitFault);
    audit.Record(SecurityEvent.Consent,committed?SecurityOutcome.Allowed:SecurityOutcome.Rejected);
});
app.MapPost("/connect/token", async (HttpContext http, AppDbContext db, SessionTokenBindingService binding, IdentityAccessPolicy access, IdentitySecurityAudit audit) =>
{
    var oidc=http.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("Missing validated request.");
    if ((oidc.ClientId!=clientId && oidc.ClientId!=foreignClient) || (!oidc.IsAuthorizationCodeGrantType() && !oidc.IsRefreshTokenGrantType()))
    { await Reject(http,Errors.InvalidGrant); return; }
    var authenticated=await http.AuthenticateAsync(server);
    var principal=authenticated.Principal;
    if (!authenticated.Succeeded || principal is null) { await Reject(http,Errors.InvalidGrant); return; }
    await using var tx=await db.Database.BeginTransactionAsync(http.RequestAborted);
    var bound=await binding.LockAndValidateAsync(principal,oidc.ClientId,true,http.RequestAborted);
    if (bound is null || !await access.CanIssueAsync(principal,principal.GetScopes(),http.RequestAborted))
    { audit.Record(SecurityEvent.TokenIssue,SecurityOutcome.Rejected); await Reject(http,Errors.InvalidGrant); return; }
    // Hard session expiry is checked at issuance AND each use. Do not extend the original refresh lifetime.
    // A near-expiry access token is capped by remaining absolute session time.
    // Allow for provider write/signing latency. The session DB check is still authoritative.
    var remaining=bound.ExpiresAt-DateTimeOffset.UtcNow-TimeSpan.FromSeconds(2);
    if (remaining<=TimeSpan.Zero) { await Reject(http,Errors.InvalidGrant); return; }
    principal.SetAccessTokenLifetime(remaining<IdentityRuntime.AccessLifetime ? remaining : IdentityRuntime.AccessLifetime);
    principal.SetIdentityTokenLifetime(remaining<IdentityRuntime.AccessLifetime ? remaining : IdentityRuntime.AccessLifetime);
    principal.SetRefreshTokenLifetime(remaining<IdentityRuntime.RefreshLifetime ? remaining : IdentityRuntime.RefreshLifetime);
    var committed=await SignInAndCommit(http,principal,tx,commitFault);
    audit.Record(SecurityEvent.TokenIssue,committed?SecurityOutcome.Allowed:SecurityOutcome.Rejected);
});
app.MapGet("/api/v1/me", async (HttpContext http, SessionTokenBindingService binding, ProfileService profiles,
    IdentityAccessPolicy access,IdentitySecurityAudit audit) =>
{
    var bound=await binding.ValidateAsync(http.User,null,true,http.RequestAborted);
    if (bound is null) { audit.Record(SecurityEvent.ProfileRead,SecurityOutcome.Rejected); return Results.Unauthorized(); }
    if(!await access.AllowsAsync(http.User,IdentityAccessPolicy.ReadProfile,http.RequestAborted))
    { audit.Record(SecurityEvent.ProfileRead,SecurityOutcome.Rejected); return Results.StatusCode(403); }
    var profile=await profiles.GetAsync(http.User,http.RequestAborted);
    if(profile is null) return Results.Unauthorized();
    audit.Record(SecurityEvent.ProfileRead,SecurityOutcome.Allowed);
    return Results.Ok(new { subject=bound.UserId, session=bound.SessionId, profile.DisplayName,profile.Version });
}).RequireAuthorization("bound-user");
app.MapPatch("/api/v1/me",async (HttpContext http,ProfilePatch input,AppDbContext db,
    SessionTokenBindingService binding,ProfileService profiles,IdentityAccessPolicy access,IdentitySecurityAudit audit) =>
{
    // Bearer only, no cookie authority; keep reset/logout from committing concurrently with a sensitive write.
    await using var tx=await db.Database.BeginTransactionAsync(http.RequestAborted);
    if(await binding.LockAndValidateAsync(http.User,null,true,http.RequestAborted) is null)
    { audit.Record(SecurityEvent.ProfileWrite,SecurityOutcome.Rejected); return Results.Unauthorized(); }
    if(!await access.AllowsAsync(http.User,IdentityAccessPolicy.WriteProfile,http.RequestAborted))
    { audit.Record(SecurityEvent.ProfileWrite,SecurityOutcome.Rejected); return Results.StatusCode(403); }
    var updated=await profiles.UpdateDisplayNameAsync(http.User,input.DisplayName,input.Version,http.RequestAborted);
    if(updated.Status==ProfileWriteStatus.Updated)
    {
        await tx.CommitAsync(http.RequestAborted);
        audit.Record(SecurityEvent.ProfileWrite,SecurityOutcome.Allowed);
        return Results.Ok(updated.Profile);
    }
    audit.Record(SecurityEvent.ProfileWrite,updated.Status==ProfileWriteStatus.NotFoundOrConflict ? SecurityOutcome.Conflict : SecurityOutcome.Invalid);
    return updated.Status switch {
        ProfileWriteStatus.Invalid=>Results.BadRequest(),
        ProfileWriteStatus.NotFoundOrConflict=>Results.Conflict(),
        _=>Results.Unauthorized() };
}).RequireAuthorization("bound-user");
app.MapGet("/fixture/admin-check",async (HttpContext http,SessionTokenBindingService binding,IdentityAccessPolicy access,IdentitySecurityAudit audit)=>
{
    if(await binding.ValidateAsync(http.User,null,true,http.RequestAborted) is null) return Results.Unauthorized();
    var allowed=await access.AllowsAsync(http.User,IdentityAccessPolicy.ReadAdmin,http.RequestAborted);
    audit.Record(SecurityEvent.AdminRead,allowed ? SecurityOutcome.Allowed : SecurityOutcome.Rejected);
    return allowed ? Results.NoContent() : Results.StatusCode(403);
}).RequireAuthorization("bound-user");
app.MapGet("/fixture/system-check",(IdentitySecurityAudit audit)=>
{
    audit.Record(SecurityEvent.SystemAccess,SecurityOutcome.Rejected);
    return Results.StatusCode(403); // no human token can receive machine-client authority
}).RequireAuthorization("bound-user");
app.MapPost("/fixture/logout", async (HttpContext http, SessionTokenBindingService binding, IdentitySecurityAudit audit) =>
{
    var ok=await binding.LogoutAsync(http.User,false,http.RequestAborted);
    audit.Record(SecurityEvent.Logout,ok?SecurityOutcome.Allowed:SecurityOutcome.Rejected);
    return ok?Results.NoContent():Results.Unauthorized();
}).RequireAuthorization("bound-user");
app.MapPost("/fixture/logout-all", async (HttpContext http, SessionTokenBindingService binding, IdentitySecurityAudit audit) =>
{
    var ok=await binding.LogoutAsync(http.User,true,http.RequestAborted);
    audit.Record(SecurityEvent.Logout,ok?SecurityOutcome.Allowed:SecurityOutcome.Rejected);
    return ok?Results.NoContent():Results.Unauthorized();
}).RequireAuthorization("bound-user");

var deviceProof=app.Services.GetRequiredService<LoginDeviceProof>();
var proofCookie=deviceProof.Issue();
Check(deviceProof.Read(proofCookie) is Guid && deviceProof.Read("tampered"+proofCookie) is null &&
    deviceProof.Read(null) is null,"signed device proof rejects tampering and missing cookie");
await app.StartAsync();
try
{
    using var a1=Client(); using var a2=Client(); using var b=Client(); using var guest=Client();
    Check((await guest.GetAsync("/api/v1/me")).StatusCode==HttpStatusCode.Unauthorized,"guest profile denied");
    Check((await guest.PostAsJsonAsync("/fixture/login/primary",new LoginRequest(emailA,password))).StatusCode==HttpStatusCode.BadRequest,
        "login anti-forgery proof required");
    await Login(a1,emailA,password); await Login(a2,emailA,password); await Login(b,emailB,password);
    var verifier=WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(48));
    var challenge=WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
    var noProof=await Authorize(a1,null);
    Check(!HasCode(noProof),"missing PKCE denied");
    Check(!HasCode(await Authorize(a1,challenge,redirectOverride:"https://127.0.0.1:5299/other")),
        "unregistered redirect denied");
    Check(!HasCode(await Authorize(a1,challenge,scope:"openid offline_access profile.read admin")),
        "unregistered scope denied");
    Check(!HasCode(await Authorize(a1,challenge,clientOverride:"unregistered-client")),"unregistered client denied");
    Check(!HasCode(await Authorize(a1,verifier,method:"plain")),"plain PKCE denied");
    var readOnly=await BeginAuthorize(a1,challenge);
    Check(readOnly.StatusCode==HttpStatusCode.OK && !HasCode(readOnly),"GET authorize is read-only and issues no code");
    Check(!HasCode(await PostAuthorize(a1,challenge,null)),"POST consent missing CSRF denied");
    Check(!HasCode(await PostAuthorize(a1,challenge,"invalid")),"POST consent forged CSRF denied");
    Check(!HasCode(await Authorize(a1,challenge,scope:"openid offline_access admin.read")),"Customer cannot request Admin scope");
    var beforeFault=await CountAuthorizations(users[0]);
    commitFault.Arm();
    var consentFault=await Authorize(a1,challenge);
    Check(consentFault.StatusCode==HttpStatusCode.ServiceUnavailable && consentFault.Headers.Location is null &&
        string.IsNullOrEmpty(await consentFault.Content.ReadAsStringAsync()) && await CountAuthorizations(users[0])==beforeFault,
        "injected consent commit fault rolls back grant and returns no code or redirect");
    var code=ReadCode(await Authorize(a1,challenge,scope:"openid offline_access profile.read profile.write"));
    Check(!HasCode(await Authorize(a1,challenge)),"second grant on same session denied");
    using var badDevice=Client(); await Login(badDevice,emailA,password);
    var badCode=ReadCode(await Authorize(badDevice,challenge));
    var bad=await Token(badDevice,new Dictionary<string,string>{{"grant_type","authorization_code"},{"client_id",clientId},
        {"redirect_uri",redirect},{"code",badCode},{"code_verifier",WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(48))}});
    Check(!bad.Success,"wrong PKCE verifier denied");
    var pairA=await Exchange(a1,code,verifier);
    var pairA2=await Issue(a2);
    var pairB=await Issue(b);
    Check(pairA.Success && pairA2.Success && pairB.Success && pairA.Refresh is not null && pairA.ExpiresIn is >0 and <=900,
        "actual authorization code grants issue access and refresh tokens with <=15 minute access TTL");
    var meA=await Me(a1,pairA.Access!); var meA2=await Me(a2,pairA2.Access!); var meB=await Me(b,pairB.Access!);
    Check(meA.Subject==users[0] && meA2.Subject==users[0] && meA.Session!=meA2.Session &&
        meB.Subject==users[1] && meB.Name=="Fixture B" && meA.Name=="Fixture A",
        "wire profile subject, grant and distinct devices bound; account isolation");
    Check((await SendBearer(a1,HttpMethod.Get,"/api/v1/me",pairA.Access!+"x")).StatusCode==HttpStatusCode.Unauthorized,
        "tampered bearer denied");
    using var noScope=Client(); await Login(noScope,emailB,password);
    var noScopePair=await Exchange(noScope,ReadCode(await Authorize(noScope,challenge,scope:"openid offline_access")),verifier);
    Check(noScopePair.Success && (await SendBearer(noScope,HttpMethod.Get,"/api/v1/me",noScopePair.Access!)).StatusCode==HttpStatusCode.Forbidden,
        "valid bearer without profile.read is forbidden");
    // Actual PATCH profile contract, strict JSON and scope/DB role boundary.
    using var patchGuest=await Patch(guest,null,new {displayName="Not allowed",version=meA.Version});
    Check(patchGuest.StatusCode==HttpStatusCode.Unauthorized,"guest profile write denied");
    using var patchReadOnly=await Patch(a2,pairA2.Access!,new {displayName="Not allowed",version=meA.Version});
    Check(patchReadOnly.StatusCode==HttpStatusCode.Forbidden,"read scope cannot write profile");
    using var cross=await Patch(a1,pairA.Access!,new {displayName="Wrong owner",version=meB.Version,userId=meB.Subject});
    Check(cross.StatusCode==HttpStatusCode.BadRequest,"profile rejects userId override/unmapped field");
    using var wrongVersion=await Patch(a1,pairA.Access!,new {displayName="Wrong version",version=meB.Version});
    Check(wrongVersion.StatusCode==HttpStatusCode.Conflict,"another account version cannot update profile");
    using var invalidName=await Patch(a1,pairA.Access!,new {displayName=new string('x',81),version=meA.Version});
    Check(invalidName.StatusCode==HttpStatusCode.BadRequest,"profile display name length validated");
    var p1=Patch(a1,pairA.Access!,new {displayName="Updated A one",version=meA.Version});
    var p2=Patch(a1,pairA.Access!,new {displayName="Updated A two",version=meA.Version});
    var results=await Task.WhenAll(p1,p2);
    Check(results.Count(x=>x.StatusCode==HttpStatusCode.OK)==1 && results.Count(x=>x.StatusCode==HttpStatusCode.Conflict)==1 &&
        results.All(x=>x.Headers.CacheControl?.NoStore==true),"concurrent profile write one winner, stale version conflict, no-store");
    var updatedA=await Me(a1,pairA.Access!);
    Check(updatedA.Version!=meA.Version && updatedA.Name.StartsWith("Updated A",StringComparison.Ordinal) &&
        (await Me(b,pairB.Access!)).Name=="Fixture B","owner-only patch; other account unchanged");
    Check((await SendBearer(a1,HttpMethod.Get,"/fixture/admin-check",pairA.Access!)).StatusCode==HttpStatusCode.Forbidden &&
        (await SendBearer(a1,HttpMethod.Get,"/fixture/system-check",pairA.Access!)).StatusCode==HttpStatusCode.Forbidden,
        "Customer bearer denied Admin and System");
    using var admin=Client(); await Login(admin,emailAdmin,password);
    Check(!HasCode(await Authorize(admin,challenge,scope:"openid offline_access profile.read")),"Admin cannot request Customer scope");
    var adminPair=await Exchange(admin,ReadCode(await Authorize(admin,challenge,scope:"openid offline_access admin.read")),verifier);
    Check(adminPair.Success && (await SendBearer(admin,HttpMethod.Get,"/fixture/admin-check",adminPair.Access!)).StatusCode==HttpStatusCode.NoContent &&
        (await SendBearer(admin,HttpMethod.Get,"/api/v1/me",adminPair.Access!)).StatusCode==HttpStatusCode.Forbidden &&
        (await SendBearer(admin,HttpMethod.Get,"/fixture/system-check",adminPair.Access!)).StatusCode==HttpStatusCode.Forbidden,
        "Admin marker allowed only with DB role and admin scope, Customer and System denied");
    Check(await With(async sp=>{
        var manager=sp.GetRequiredService<UserManager<ApplicationUser>>();
        var u=(await manager.FindByIdAsync(users[2].ToString("D")))!;
        return (await manager.RemoveFromRoleAsync(u,IdentityAccessPolicy.Admin)).Succeeded;
    }) && (await SendBearer(admin,HttpMethod.Get,"/fixture/admin-check",adminPair.Access!)).StatusCode==HttpStatusCode.Forbidden &&
        !(await Refresh(admin,adminPair.Refresh!)).Success,"removed Admin role denies old bearer and refresh");
    using var missing=Client(); await Login(missing,emailMissing,password);
    Check(!HasCode(await Authorize(missing,challenge)),"unassigned role denied grant");
    using var humanSystem=Client(); await Login(humanSystem,emailSystem,password);
    Check(!HasCode(await Authorize(humanSystem,challenge)),"human System role denied grant");
    using var foreign=Client(); await Login(foreign,emailB,password,"foreign");
    var foreignPair=await Exchange(foreign,ReadCode(await Authorize(foreign,challenge,clientOverride:foreignClient)),verifier,foreignClient);
    Check(foreignPair.Success && (await SendBearer(foreign,HttpMethod.Get,"/api/v1/me",foreignPair.Access!)).StatusCode==HttpStatusCode.Unauthorized,
        "valid signed token for wrong resource audience denied");
    var initialExpiry=await RefreshExpiry(meA.Session);
    var rotated=await Refresh(a1,pairA.Refresh!);
    Check(rotated.Success && rotated.Refresh!=null && rotated.Refresh!=pairA.Refresh && rotated.ExpiresIn is >0 and <=900
        && (await Me(a1,rotated.Access!)).Session==meA.Session,"refresh rotates, preserves exact session, access TTL bounded");
    Check(await RefreshExpiry(meA.Session)==initialExpiry,"rotated refresh expiration does not slide or exceed absolute session expiry");
    Check(! (await Refresh(a1,pairA.Refresh!)).Success,"redeemed refresh replay denied without leeway");
    Check(! (await Refresh(a1,rotated.Refresh!)).Success
        && (await SendBearer(a1,HttpMethod.Get,"/api/v1/me",rotated.Access!)).StatusCode==HttpStatusCode.Unauthorized
        && (await Me(a2,pairA2.Access!)).Session==meA2.Session && (await Me(b,pairB.Access!)).Subject==users[1],
        "reuse invalidates grant/token chain; separate session/account unaffected");
    using var replayDevice=Client(); await Login(replayDevice,emailA,password);
    var replayCode=ReadCode(await Authorize(replayDevice,challenge));
    Check((await Exchange(replayDevice,replayCode,verifier)).Success && !(await Exchange(replayDevice,replayCode,verifier)).Success,
        "first code exchange succeeds; independent authorization code replay denied");
    // Logout one, then logout-all on different sessions. Actual validated bearer required.
    using var a3=Client(); await Login(a3,emailA,password); var pairA3=await Issue(a3);
    Check((await SendBearer(a2,HttpMethod.Post,"/fixture/logout",pairA2.Access!)).StatusCode==HttpStatusCode.NoContent
        && (await SendBearer(a2,HttpMethod.Get,"/api/v1/me",pairA2.Access!)).StatusCode==HttpStatusCode.Unauthorized
        && !(await Refresh(a2,pairA2.Refresh!)).Success && (await Me(a3,pairA3.Access!)).Subject==users[0],
        "logout one revokes exact device grant/tokens, another device remains active");
    using var a4=Client(); await Login(a4,emailA,password); var pairA4=await Issue(a4);
    Check((await SendBearer(a3,HttpMethod.Post,"/fixture/logout-all",pairA3.Access!)).StatusCode==HttpStatusCode.NoContent
        && (await SendBearer(a4,HttpMethod.Get,"/api/v1/me",pairA4.Access!)).StatusCode==HttpStatusCode.Unauthorized
        && !(await Refresh(a4,pairA4.Refresh!)).Success && (await Me(b,pairB.Access!)).Subject==users[1],
        "logout all revokes owned grants/tokens only");
    using var a5=Client(); await Login(a5,emailA,password); var pairA5=await Issue(a5);
    var expiry=await Me(a5,pairA5.Access!);
    await With(async sp =>
    {
        var db=sp.GetRequiredService<AppDbContext>();
        var now=DateTimeOffset.UtcNow;
        return await db.IdentitySessions.Where(s=>s.Id==expiry.Session && s.UserId==users[0])
            .ExecuteUpdateAsync(set=>set.SetProperty(s=>s.CreatedAt,now.AddDays(-7)).SetProperty(s=>s.ExpiresAt,now.AddSeconds(-1)));
    });
    Check((await SendBearer(a5,HttpMethod.Get,"/api/v1/me",pairA5.Access!)).StatusCode==HttpStatusCode.Unauthorized
        && !(await Refresh(a5,pairA5.Refresh!)).Success,"absolute expired session denies still-signed token and refresh");
    using var a6=Client(); await Login(a6,emailA,password); var pairA6=await Issue(a6);
    Check(await With(sp=>sp.GetRequiredService<AccountVerificationService>().RequestRecoveryAsync(emailA))==RegistrationStatus.Accepted,
        "synthetic recovery requested");
    var proof=mailbox.Read(emailA);
    // Refresh and real reset run concurrently; no resulting bearer/refresh may survive reset.
    var refreshRace=Refresh(a6,pairA6.Refresh!);
    var resetRace=With(sp=>sp.GetRequiredService<AccountVerificationService>().ResetPasswordAsync(proof.Id,proof.Secret,newPassword));
    await Task.WhenAll(refreshRace,resetRace);
    var raced=await refreshRace;
    Check(await resetRace && (await SendBearer(a6,HttpMethod.Get,"/api/v1/me",pairA6.Access!)).StatusCode==HttpStatusCode.Unauthorized
        && (!raced.Success || ((await SendBearer(a6,HttpMethod.Get,"/api/v1/me",raced.Access!)).StatusCode==HttpStatusCode.Unauthorized
            && !(await Refresh(a6,raced.Refresh!)).Success)) && (await Me(b,pairB.Access!)).Subject==users[1],
        "concurrent password reset and wire refresh leave no usable stale token; other account unaffected");
    // Unknown email throttles the same way as a known address; changing casing/whitespace or device
    // cannot bypass the normalized account bucket. Do not create or lock a real unknown account.
    var unknown=prefix+"-unknown@example.invalid";
    for(var i=0;i<10;i++)
    {
        using var attempt=Client();
        using var res=await LoginRequestAsync(attempt,i%2==0?unknown:(" "+unknown.ToUpperInvariant()+" "),password);
        Check(res.StatusCode==HttpStatusCode.Unauthorized,"generic unknown credential rejection");
    }
    using var overflow=Client();
    using var blocked=await LoginRequestAsync(overflow,unknown,password,forwarded:"198.51.100.99");
    Check((int)blocked.StatusCode==429 && blocked.Headers.RetryAfter is not null &&
        blocked.Headers.CacheControl?.NoStore==true,"HTTP account limit 429 across fresh devices and untrusted forwarded IP");
    var entries=wireAudit.Messages.ToArray();
    Check(entries.Length>0 && entries.Any(x=>x=="Identity security Login Throttled") &&
        entries.Any(x=>x=="Identity security ProfileWrite Allowed") &&
        entries.Any(x=>x=="Identity security ProfileWrite Conflict") &&
        entries.Any(x=>x=="Identity security AdminRead Rejected") &&
        entries.All(x=>Enum.GetValues<SecurityEvent>().Any(e=>Enum.GetValues<SecurityOutcome>()
            .Any(o=>x==$"Identity security {e} {o}"))),
        "audit records allowlisted event/outcome only, never credentials, email, claims or profile");
    Console.WriteLine("PASS isolated HTTPS operational security, limiter, profile, roles, audit and existing wire regressions");
}
finally
{
    await app.StopAsync();
    await With(async sp =>
    {
        var db=sp.GetRequiredService<AppDbContext>();
        var clients=sp.GetRequiredService<IOpenIddictApplicationManager>();
        foreach(var id in new[]{clientId,foreignClient})
        {
            var client=await clients.FindByClientIdAsync(id);
            if(client is not null) await clients.DeleteAsync(client);
        }
        var count=await db.Users.Where(u=>users.Contains(u.Id) && u.Email!.EndsWith("@example.invalid")).ExecuteDeleteAsync();
        await db.Roles.Where(r=>createdRoles.Contains(r.Id)).ExecuteDeleteAsync();
        return count;
    });
}

async Task<int> CountAuthorizations(Guid userId)=>await With(async sp=>{
    var manager=sp.GetRequiredService<IOpenIddictAuthorizationManager>();
    var count=0;
    await foreach(var entry in manager.FindBySubjectAsync(userId.ToString("D"))) count++;
    return count;
});
async Task<DateTimeOffset> RefreshExpiry(Guid sessionId)=>await With(async sp=>
{
    var db=sp.GetRequiredService<AppDbContext>();
    var s=await db.IdentitySessions.AsNoTracking().SingleAsync(x=>x.Id==sessionId);
    var manager=sp.GetRequiredService<IOpenIddictTokenManager>();
    var dates=new List<DateTimeOffset>();
    await foreach(var entry in manager.FindByAuthorizationIdAsync(s.AuthorizationId!))
    {
        var type=await manager.GetTypeAsync(entry);
        // OpenIddict storage uses the token type identifier in newer versions. Accept the explicitly
        // named standardized refresh token type (and the older refresh_token storage representation).
        if((type==TokenTypeHints.RefreshToken || type=="urn:ietf:params:oauth:token-type:refresh_token") &&
            await manager.HasStatusAsync(entry,Statuses.Valid) &&
            await manager.GetExpirationDateAsync(entry) is DateTimeOffset expiration) dates.Add(expiration);
    }
    Check(dates.Count==1,$"exactly one valid refresh entry (count={dates.Count})");
    Check(s.ExpiresAt-s.CreatedAt==TimeSpan.FromDays(7),"absolute DB session lifetime seven days");
    Check(dates[0]<=s.ExpiresAt,$"refresh expiry bounded by session (remaining gap ms={(s.ExpiresAt-dates[0]).TotalMilliseconds:F0})");
    return dates[0];
});
HttpClient Client()
{
    var handler=new HttpClientHandler { AllowAutoRedirect=false, UseCookies=true, CookieContainer=new() };
    // Pinned, short-lived loopback fixture certificate; no bypass in cloud host.
    handler.ServerCertificateCustomValidationCallback=(_,certificate,_,errors)=>
        certificate is not null && certificate.Thumbprint==tls.Thumbprint &&
        (errors & (SslPolicyErrors.RemoteCertificateNameMismatch|SslPolicyErrors.RemoteCertificateNotAvailable))==0;
    return new HttpClient(handler) { BaseAddress=new Uri(origin), Timeout=TimeSpan.FromSeconds(20) };
}
async Task<HttpResponseMessage> LoginRequestAsync(HttpClient client,string email,string p,string kind="primary",string? forwarded=null)
{
    using var json=JsonDocument.Parse(await client.GetStringAsync("/fixture/csrf"));
    using var req=new HttpRequestMessage(HttpMethod.Post,"/fixture/login/"+kind) {Content=JsonContent.Create(new LoginRequest(email,p))};
    req.Headers.Add("X-CSRF-TOKEN",json.RootElement.GetProperty("csrf").GetString());
    if(forwarded is not null) req.Headers.Add("X-Forwarded-For",forwarded);
    return await client.SendAsync(req);
}
async Task Login(HttpClient client,string email,string p,string kind="primary")
{
    using var res=await LoginRequestAsync(client,email,p,kind);
    Check(res.StatusCode==HttpStatusCode.NoContent,"CSRF-checked credential login");
    Check(res.Headers.TryGetValues("Set-Cookie",out var values) && values.Any(x=>x.Contains("__Host-ysuper-wire=") &&
        x.Contains("secure",StringComparison.OrdinalIgnoreCase) && x.Contains("httponly",StringComparison.OrdinalIgnoreCase)),
        "secure HttpOnly login cookie");
}
Dictionary<string,string> Params(string? challenge,string redirectOverride,string scope,string clientOverride,string method)
{
    var parameters=new Dictionary<string,string> {["client_id"]=clientOverride,["redirect_uri"]=redirectOverride,
        ["response_type"]="code",["scope"]=scope,["state"]="wire-state",["nonce"]="wire-nonce"};
    if(challenge is not null){parameters["code_challenge"]=challenge;parameters["code_challenge_method"]=method;}
    return parameters;
}
Task<HttpResponseMessage> BeginAuthorize(HttpClient client,string? challenge,string redirectOverride=redirect,
    string scope="openid offline_access profile.read",string clientOverride=clientId,string method="S256") =>
    client.GetAsync(QueryHelpers.AddQueryString("/connect/authorize",Params(challenge,redirectOverride,scope,clientOverride,method)
        .ToDictionary(x=>x.Key,x=>(string?)x.Value)));
async Task<HttpResponseMessage> PostAuthorize(HttpClient client,string? challenge,string? proof,string redirectOverride=redirect,
    string scope="openid offline_access profile.read",string clientOverride=clientId,string method="S256")
{
    using var req=new HttpRequestMessage(HttpMethod.Post,"/connect/authorize") {
        Content=new FormUrlEncodedContent(Params(challenge,redirectOverride,scope,clientOverride,method)) };
    if(proof is not null) req.Headers.Add("X-CSRF-TOKEN",proof);
    return await client.SendAsync(req);
}
async Task<HttpResponseMessage> Authorize(HttpClient client,string? challenge,string redirectOverride=redirect,
    string scope="openid offline_access profile.read",string clientOverride=clientId,string method="S256")
{
    var begin=await BeginAuthorize(client,challenge,redirectOverride,scope,clientOverride,method);
    if(begin.StatusCode!=HttpStatusCode.OK) return begin;
    using var json=JsonDocument.Parse(await begin.Content.ReadAsStringAsync());
    var proof=json.RootElement.GetProperty("csrf").GetString();
    begin.Dispose();
    return await PostAuthorize(client,challenge,proof,redirectOverride,scope,clientOverride,method);
}
static bool HasCode(HttpResponseMessage res)
{
    Check((int)res.StatusCode<500,"authorization response is not a server failure");
    return res.Headers.Location is Uri uri && uri.IsAbsoluteUri && QueryHelpers.ParseQuery(uri.Query).ContainsKey("code");
}
string ReadCode(HttpResponseMessage res)
{
    var location=res.Headers.Location;
    Check(res.StatusCode==HttpStatusCode.Redirect && location is not null && location.IsAbsoluteUri
        && location.GetLeftPart(UriPartial.Path)==redirect && QueryHelpers.ParseQuery(location.Query)["state"]=="wire-state"
        && HasCode(res),"exact registered redirect, state and authorization code");
    return QueryHelpers.ParseQuery(location!.Query)["code"].ToString();
}
async Task<TokenPair> Token(HttpClient client,Dictionary<string,string> form)
{
    using var res=await client.PostAsync("/connect/token",new FormUrlEncodedContent(form));
    if(!res.IsSuccessStatusCode)
    {
        Check(res.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized,"token rejection returns protocol 4xx, not server failure");
        return new(false,null,null,0);
    }
    using var json=JsonDocument.Parse(await res.Content.ReadAsStringAsync());
    var r=json.RootElement;
    return new(true,r.GetProperty("access_token").GetString(),
        r.TryGetProperty("refresh_token",out var refresh)?refresh.GetString():null,r.GetProperty("expires_in").GetInt32());
}
Task<TokenPair> Exchange(HttpClient client,string code,string verifier,string selectedClient=clientId)=>Token(client,new() {
    ["grant_type"]="authorization_code",["code"]=code,["code_verifier"]=verifier,["redirect_uri"]=redirect,["client_id"]=selectedClient});
Task<TokenPair> Refresh(HttpClient client,string token)=>Token(client,new() {
    ["grant_type"]="refresh_token",["refresh_token"]=token,["client_id"]=clientId});
async Task<TokenPair> Issue(HttpClient client)
{
    var verifier=WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(48));
    var challenge=WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
    var pair=await Exchange(client,ReadCode(await Authorize(client,challenge)),verifier);
    Check(pair.Success && pair.Access is not null && pair.Refresh is not null,"device issues initial token pair");
    return pair;
}
static async Task<HttpResponseMessage> SendBearer(HttpClient client,HttpMethod method,string path,string token)
{
    using var req=new HttpRequestMessage(method,path);
    req.Headers.Authorization=new AuthenticationHeaderValue("Bearer",token);
    return await client.SendAsync(req);
}
static async Task<HttpResponseMessage> Patch(HttpClient client,string? token,object payload)
{
    using var req=new HttpRequestMessage(HttpMethod.Patch,"/api/v1/me"){Content=JsonContent.Create(payload)};
    if(token is not null) req.Headers.Authorization=new AuthenticationHeaderValue("Bearer",token);
    return await client.SendAsync(req);
}
static async Task<MeView> Me(HttpClient client,string token)
{
    using var res=await SendBearer(client,HttpMethod.Get,"/api/v1/me",token);
    Check(res.IsSuccessStatusCode && res.Headers.CacheControl?.NoStore==true,"validated bearer no-store profile");
    using var json=JsonDocument.Parse(await res.Content.ReadAsStringAsync());
    return new(json.RootElement.GetProperty("subject").GetGuid(),json.RootElement.GetProperty("session").GetGuid(),
        json.RootElement.GetProperty("displayName").GetString()!,json.RootElement.GetProperty("version").GetGuid());
}
static async Task Reject(HttpContext http,string error)
{
    await http.ForbidAsync(server,new AuthenticationProperties(new Dictionary<string,string?> {
        [OpenIddictServerAspNetCoreConstants.Properties.Error]=error }));
}
static bool SameOrigin(HttpContext http) =>
    !http.Request.Headers.TryGetValue("Origin",out var originHeader) || originHeader.Count==1 && originHeader[0]==origin;
static async Task<bool> SignInAndCommit(HttpContext http,ClaimsPrincipal principal,IDbContextTransaction tx,WireCommitFault fault)
{
    // CI-only deterministic precommit failure: response bytes held until commit.
    var original=http.Response.Body;
    await using var buffer=new MemoryStream();
    http.Response.Body=buffer;
    try
    {
        await http.SignInAsync(server,principal);
        if(fault.Consume()) throw new WireCommitException();
        await tx.CommitAsync(http.RequestAborted);
    }
    catch(WireCommitException)
    {
        await tx.RollbackAsync(http.RequestAborted);
        http.Response.Body=original;
        if(http.Response.HasStarted) { http.Abort(); return false; }
        http.Response.Clear();
        http.Response.Headers.CacheControl="no-store";
        http.Response.StatusCode=503;
        return false;
    }
    finally { http.Response.Body=original; }
    buffer.Position=0;
    await buffer.CopyToAsync(original,http.RequestAborted);
    return true;
}
static void VerifyLimiter()
{
    var window=TimeSpan.FromMinutes(1);
    AttemptWindow W(int n)=>new(n,window);
    var clock=new WireTime();
    var ip=IPAddress.Parse("192.0.2.1");
    var other=IPAddress.Parse("192.0.2.2");
    var dev=Guid.NewGuid();var dev2=Guid.NewGuid();
    using(var l=new LoginAttemptLimiter(clock,new(W(100),W(2),W(100),W(100),100)))
    {
        Check(l.TryAcquire(ip,dev,"A") && l.TryAcquire(ip,dev2,"B") && !l.TryAcquire(ip,Guid.NewGuid(),"C") &&
            l.TryAcquire(other,dev2,"C"),"IP limit across accounts/devices");
    }
    using(var l=new LoginAttemptLimiter(clock,new(W(100),W(100),W(2),W(100),100)))
    {
        Check(l.TryAcquire(ip,dev,"A") && l.TryAcquire(other,dev,"B") && !l.TryAcquire(ip,dev,"C") &&
            l.TryAcquire(ip,dev2,"C"),"device budget across IP and account changes");
    }
    using(var l=new LoginAttemptLimiter(clock,new(W(100),W(100),W(100),W(2),100)))
    {
        Check(l.TryAcquire(ip,dev,"A") && l.TryAcquire(other,dev2,"A") && !l.TryAcquire(ip,dev,"A") &&
            l.TryAcquire(ip,dev,"B"),"account budget across IP/devices");
        clock.Advance(window);
        Check(l.TryAcquire(ip,dev,"A"),"expired window permits new attempt");
    }
    using(var l=new LoginAttemptLimiter(clock,new(W(3),W(100),W(100),W(100),100)))
    {
        var concurrent=Enumerable.Range(0,30).AsParallel().Count(i=>l.TryAcquire(other,Guid.NewGuid(),"A"+i));
        Check(concurrent==3,"global limit atomic under concurrent traffic");
    }
    using(var l=new LoginAttemptLimiter(clock,new(W(100),W(100),W(100),W(100),6)))
    {
        Check(l.TryAcquire(ip,dev,"A") && l.TryAcquire(ip,dev,"B") &&
            l.TryAcquire(ip,dev,"C") && l.TryAcquire(ip,dev,"D") &&
            !l.TryAcquire(ip,dev,"E") && l.PartitionCount==6,"partition cap fail closed, active buckets not evicted");
        clock.Advance(window);
        Check(l.TryAcquire(other,dev2,"E") && l.PartitionCount<=6,"expired partitions reclaimed with bounded state");
    }
    using(var l=new LoginAttemptLimiter(clock,new(W(100),W(1),W(100),W(100),100)))
    {
        Check(l.TryAcquire(IPAddress.Parse("2001:db8:1::1"),dev,"A") &&
            !l.TryAcquire(IPAddress.Parse("2001:db8:1::2"),dev2,"B") &&
            l.TryAcquire(IPAddress.Parse("2001:db8:2::1"),dev2,"B"),"IPv6 rotating addresses share /64 IP budget");
    }
}
static void Check(bool condition,string label)
{
    if(!condition) throw new InvalidOperationException(label);
    Console.WriteLine("PASS "+label);
}
sealed record LoginRequest(string Email,string Password);
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
sealed record ProfilePatch(string? DisplayName,Guid Version);
sealed record TokenPair(bool Success,string? Access,string? Refresh,int ExpiresIn);
sealed record MeView(Guid Subject,Guid Session,string Name,Guid Version);
sealed class WireTime:TimeProvider
{
    private long ticks;
    public override long TimestampFrequency=>TimeSpan.TicksPerSecond;
    public override long GetTimestamp()=>ticks;
    public void Advance(TimeSpan duration)=>ticks+=duration.Ticks;
}
sealed class WireCommitException:Exception {}
sealed class WireCommitFault
{
    private int armed;
    public void Arm()=>Interlocked.Exchange(ref armed,1);
    public bool Consume()=>Interlocked.Exchange(ref armed,0)==1;
}
sealed class WireAuditSink:ILoggerProvider
{
    public System.Collections.Concurrent.ConcurrentQueue<string> Messages {get;}=new();
    public ILogger CreateLogger(string categoryName)=>new Sink(this,categoryName==typeof(IdentitySecurityAudit).FullName);
    public void Dispose(){}
    private sealed class Sink(WireAuditSink owner,bool enabled):ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState:notnull=>null;
        public bool IsEnabled(LogLevel level)=>enabled && level==LogLevel.Information;
        public void Log<TState>(LogLevel level,EventId eventId,TState state,Exception? exception,Func<TState,Exception?,string> formatter)
        { if(IsEnabled(level)) owner.Messages.Enqueue(formatter(state,exception)); }
    }
}
sealed class WireMailbox : IAccountVerificationMailbox
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string,(Guid Id,string Secret)> proofs=new();
    public (Guid Id,string Secret) Read(string email)=>proofs[email];
    public Task DeliverAsync(string recipient,IdentityChallengeKind purpose,Guid challengeId,string secret,DateTimeOffset expiresAt,CancellationToken ct)
    {
        if(!recipient.EndsWith("@example.invalid",StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Non-synthetic recipient.");
        proofs[recipient]=(challengeId,secret);
        return Task.CompletedTask;
    }
    public Task NotifyPasswordChangedAsync(string recipient,CancellationToken ct)=>Task.CompletedTask;
}
