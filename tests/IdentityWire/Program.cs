using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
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
const string cookie = "ysuper-wire-cookie";
const string server = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme;
const string validation = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;
var prefix = "wire-" + Guid.NewGuid().ToString("N");
var emailA = prefix + "-a@example.invalid";
var emailB = prefix + "-b@example.invalid";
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
builder.Logging.ClearProviders(); // Only explicit PASS labels; no credentials, tokens, claims, SQL or query logs.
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
builder.Services.AddAuthorization(o => o.AddPolicy("profile", policy =>
{
    policy.AddAuthenticationSchemes(validation);
    policy.RequireAuthenticatedUser();
    policy.RequireAssertion(context => context.User.HasScope("profile.read"));
}));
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
        .RegisterScopes("profile.read")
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
    foreach (var (email,name) in new[] {(emailA,"Fixture A"),(emailB,"Fixture B")})
    {
        var user = new ApplicationUser { Id=Guid.NewGuid(), Email=email, UserName=email,
            EmailConfirmed=true, Profile=new UserProfile { DisplayName=name } };
        Check((await manager.CreateAsync(user,password)).Succeeded, "confirmed synthetic user created");
        ids.Add(user.Id);
    }
    var clients = sp.GetRequiredService<IOpenIddictApplicationManager>();
    await clients.CreateAsync(new OpenIddictApplicationDescriptor
    {
        ClientId=clientId, ClientType=ClientTypes.Public, ConsentType=ConsentTypes.Implicit,
        RedirectUris={new Uri(redirect)},
        Permissions={Permissions.Endpoints.Authorization,Permissions.Endpoints.Token,
            Permissions.GrantTypes.AuthorizationCode,Permissions.GrantTypes.RefreshToken,
            Permissions.ResponseTypes.Code,Permissions.Prefixes.Scope+"profile.read"},
        Requirements={Requirements.Features.ProofKeyForCodeExchange}
    });
    return ids.ToArray();
});
app.MapGet("/fixture/csrf", (HttpContext http, IAntiforgery anti) =>
    Results.Ok(new { csrf=anti.GetAndStoreTokens(http).RequestToken }));
app.MapPost("/fixture/login", async (HttpContext http, LoginRequest input, IAntiforgery anti,
    CredentialLoginService credentials, SessionTokenBindingService binding) =>
{
    if (!await anti.IsRequestValidAsync(http)) return Results.BadRequest();
    // No arbitrary client requested by browser: only the explicitly registered synthetic first-party client.
    var credential=await credentials.LoginAsync(input.Email,input.Password,clientId,"HTTPS CI device",http.RequestAborted);
    if (credential is null) return Results.Unauthorized();
    var principal=await binding.FromCredentialAsync(credential,http.RequestAborted);
    if (principal is null) return Results.Unauthorized();
    await http.SignInAsync(cookie,principal,new AuthenticationProperties { IsPersistent=false });
    return Results.NoContent();
});
app.MapGet("/connect/authorize", async (HttpContext http, AppDbContext db, SessionTokenBindingService binding) =>
{
    var oidc=http.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("Missing validated request.");
    if (oidc.ClientId!=clientId || oidc.RedirectUri!=redirect || oidc.CodeChallengeMethod!="S256"
        || string.IsNullOrEmpty(oidc.State) || string.IsNullOrEmpty(oidc.Nonce)
        || !oidc.GetScopes().Contains(Scopes.OpenId))
    { await Reject(http,Errors.InvalidRequest); return; }
    var authenticated=await http.AuthenticateAsync(cookie);
    if (!authenticated.Succeeded || authenticated.Principal is null)
    { http.Response.StatusCode=401; return; }
    await using var tx=await db.Database.BeginTransactionAsync(http.RequestAborted);
    var principal=await binding.BindNewGrantAsync(authenticated.Principal,clientId,oidc.GetScopes(),http.RequestAborted);
    if (principal is null) { await Reject(http,Errors.AccessDenied); return; }
    await SignInAndCommit(http,principal,tx);
});
app.MapPost("/connect/token", async (HttpContext http, AppDbContext db, SessionTokenBindingService binding) =>
{
    var oidc=http.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("Missing validated request.");
    if (oidc.ClientId!=clientId || (!oidc.IsAuthorizationCodeGrantType() && !oidc.IsRefreshTokenGrantType()))
    { await Reject(http,Errors.InvalidGrant); return; }
    var authenticated=await http.AuthenticateAsync(server);
    var principal=authenticated.Principal;
    if (!authenticated.Succeeded || principal is null) { await Reject(http,Errors.InvalidGrant); return; }
    await using var tx=await db.Database.BeginTransactionAsync(http.RequestAborted);
    var bound=await binding.LockAndValidateAsync(principal,clientId,true,http.RequestAborted);
    if (bound is null) { await Reject(http,Errors.InvalidGrant); return; }
    // Hard session expiry is checked at issuance AND each use. Do not extend the original refresh lifetime.
    // A near-expiry access token is capped by remaining absolute session time.
    // Allow for provider write/signing latency. The session DB check is still authoritative.
    var remaining=bound.ExpiresAt-DateTimeOffset.UtcNow-TimeSpan.FromSeconds(2);
    if (remaining<=TimeSpan.Zero) { await Reject(http,Errors.InvalidGrant); return; }
    principal.SetAccessTokenLifetime(remaining<IdentityRuntime.AccessLifetime ? remaining : IdentityRuntime.AccessLifetime);
    principal.SetIdentityTokenLifetime(remaining<IdentityRuntime.AccessLifetime ? remaining : IdentityRuntime.AccessLifetime);
    principal.SetRefreshTokenLifetime(remaining<IdentityRuntime.RefreshLifetime ? remaining : IdentityRuntime.RefreshLifetime);
    await SignInAndCommit(http,principal,tx);
});
app.MapGet("/api/v1/me", async (HttpContext http, SessionTokenBindingService binding, ProfileService profiles) =>
{
    var bound=await binding.ValidateAsync(http.User,null,true,http.RequestAborted);
    if (bound is null) return Results.Unauthorized();
    var profile=await profiles.GetAsync(http.User,http.RequestAborted);
    return profile is null ? Results.Unauthorized() : Results.Ok(new { subject=bound.UserId, session=bound.SessionId, profile.DisplayName });
}).RequireAuthorization("profile");
app.MapPost("/fixture/logout", async (HttpContext http, SessionTokenBindingService binding) =>
    await binding.LogoutAsync(http.User,false,http.RequestAborted) ? Results.NoContent() : Results.Unauthorized())
    .RequireAuthorization("profile");
app.MapPost("/fixture/logout-all", async (HttpContext http, SessionTokenBindingService binding) =>
    await binding.LogoutAsync(http.User,true,http.RequestAborted) ? Results.NoContent() : Results.Unauthorized())
    .RequireAuthorization("profile");

await app.StartAsync();
try
{
    using var a1=Client(); using var a2=Client(); using var b=Client(); using var guest=Client();
    Check((await guest.GetAsync("/api/v1/me")).StatusCode==HttpStatusCode.Unauthorized,"guest profile denied");
    Check((await guest.PostAsJsonAsync("/fixture/login",new LoginRequest(emailA,password))).StatusCode==HttpStatusCode.BadRequest,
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
    var code=ReadCode(await Authorize(a1,challenge));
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
    Console.WriteLine("PASS isolated HTTPS authorization code/PKCE, grants, refresh rotation/reuse, protected profile, logout and reset");
}
finally
{
    await app.StopAsync();
    await With(async sp =>
    {
        var db=sp.GetRequiredService<AppDbContext>();
        var clients=sp.GetRequiredService<IOpenIddictApplicationManager>();
        var client=await clients.FindByClientIdAsync(clientId);
        if(client is not null) await clients.DeleteAsync(client);
        return await db.Users.Where(u=>users.Contains(u.Id) && u.Email!.EndsWith("@example.invalid")).ExecuteDeleteAsync();
    });
}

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
async Task Login(HttpClient client,string email,string p)
{
    using var json=JsonDocument.Parse(await client.GetStringAsync("/fixture/csrf"));
    using var req=new HttpRequestMessage(HttpMethod.Post,"/fixture/login") {Content=JsonContent.Create(new LoginRequest(email,p))};
    req.Headers.Add("X-CSRF-TOKEN",json.RootElement.GetProperty("csrf").GetString());
    using var res=await client.SendAsync(req);
    Check(res.StatusCode==HttpStatusCode.NoContent,"CSRF-checked credential login");
    Check(res.Headers.TryGetValues("Set-Cookie",out var values) && values.Any(x=>x.Contains("__Host-ysuper-wire=") &&
        x.Contains("secure",StringComparison.OrdinalIgnoreCase) && x.Contains("httponly",StringComparison.OrdinalIgnoreCase)),
        "secure HttpOnly login cookie");
}
Task<HttpResponseMessage> Authorize(HttpClient client,string? challenge,string redirectOverride=redirect,
    string scope="openid offline_access profile.read",string clientOverride=clientId,string method="S256")
{
    var parameters=new Dictionary<string,string?> {["client_id"]=clientOverride,["redirect_uri"]=redirectOverride,
        ["response_type"]="code",["scope"]=scope,["state"]="wire-state",["nonce"]="wire-nonce"};
    if(challenge is not null){parameters["code_challenge"]=challenge;parameters["code_challenge_method"]=method;}
    return client.GetAsync(QueryHelpers.AddQueryString("/connect/authorize",parameters));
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
Task<TokenPair> Exchange(HttpClient client,string code,string verifier)=>Token(client,new() {
    ["grant_type"]="authorization_code",["code"]=code,["code_verifier"]=verifier,["redirect_uri"]=redirect,["client_id"]=clientId});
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
static async Task<MeView> Me(HttpClient client,string token)
{
    using var res=await SendBearer(client,HttpMethod.Get,"/api/v1/me",token);
    Check(res.IsSuccessStatusCode && res.Headers.CacheControl?.NoStore==true,"validated bearer no-store profile");
    using var json=JsonDocument.Parse(await res.Content.ReadAsStringAsync());
    return new(json.RootElement.GetProperty("subject").GetGuid(),json.RootElement.GetProperty("session").GetGuid(),
        json.RootElement.GetProperty("displayName").GetString()!);
}
static async Task Reject(HttpContext http,string error)
{
    await http.ForbidAsync(server,new AuthenticationProperties(new Dictionary<string,string?> {
        [OpenIddictServerAspNetCoreConstants.Properties.Error]=error }));
}
static async Task SignInAndCommit(HttpContext http,ClaimsPrincipal principal,IDbContextTransaction tx)
{
    // Fixture: carry the per-user DB lock through OpenIddict writes; hold token response bytes until commit.
    // Do not ship this adapter to cloud until failure injection and streaming/header behavior are reviewed.
    var original=http.Response.Body;
    await using var buffer=new MemoryStream();
    http.Response.Body=buffer;
    try { await http.SignInAsync(server,principal); await tx.CommitAsync(http.RequestAborted); }
    finally { http.Response.Body=original; }
    buffer.Position=0;
    await buffer.CopyToAsync(original,http.RequestAborted);
}
static void Check(bool condition,string label)
{
    if(!condition) throw new InvalidOperationException(label);
    Console.WriteLine("PASS "+label);
}
sealed record LoginRequest(string Email,string Password);
sealed record TokenPair(bool Success,string? Access,string? Refresh,int ExpiresIn);
sealed record MeView(Guid Subject,Guid Session,string Name);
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
