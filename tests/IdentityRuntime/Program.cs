using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using OpenIddict.Validation;
using YSuper_BE.Data;
using YSuper_BE.Modules.Identity;
using YSuper.MailboxOperator;

if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true")
    throw new InvalidOperationException("Isolated CI fixture only.");

// Render-specific compatibility mode is opt-in, service locked and never
// equivalent to global forwarded-header trust. Actual provider topology is a
// separate deployment prerequisite; fixtures test the app-side exact guard.
Check(RenderFreeDevEdge.Load(new ConfigurationBuilder().Build()) is null, "DEV edge defaults off");
var edgeConfig = new Dictionary<string, string?>
{
    ["IdentityServer:RenderFreeEdge:Enabled"] = "true",
    ["IdentityServer:RenderFreeEdge:ProbeEnabled"] = "true",
    ["IdentityServer:Enabled"] = "false",
    ["IdentityServer:Issuer"] = "https://ysuper-be-dev.onrender.com/",
    ["RENDER_SERVICE_ID"] = "srv-dcp0q47lk1mc738f8njg",
    ["RENDER_SERVICE_NAME"] = "ysuper-be-dev",
    ["RENDER_SERVICE_TYPE"] = "web",
    ["RENDER_EXTERNAL_HOSTNAME"] = "ysuper-be-dev.onrender.com",
    ["RENDER_EXTERNAL_URL"] = "https://ysuper-be-dev.onrender.com",
    ["RENDER_GIT_BRANCH"] = "dev"
};
Check(RenderFreeDevEdge.Load(Build(edgeConfig)) is not null, "exact DEV probe config accepted");
foreach (var bad in new Dictionary<string,string>
{
    ["RENDER_SERVICE_ID"]="srv-other",
    ["RENDER_SERVICE_NAME"]="other",
    ["RENDER_SERVICE_TYPE"]="pserv",
    ["RENDER_EXTERNAL_HOSTNAME"]="other.onrender.com",
    ["RENDER_EXTERNAL_URL"]="http://ysuper-be-dev.onrender.com",
    ["RENDER_GIT_BRANCH"]="main",
    ["IdentityServer:Issuer"]="https://other.onrender.com/",
    ["ASPNETCORE_FORWARDEDHEADERS_ENABLED"]="true",
    ["FORWARDEDHEADERS_ENABLED"]="true",
    ["IdentityServer:TrustedProxyAddresses:0"]="127.0.0.1",
    ["IdentityServer:Enabled"]="true",
    ["IdentityServer:RenderFreeEdge:Enabled"]="false"
})
{
    var wrong = new Dictionary<string,string?>(edgeConfig) { [bad.Key]=bad.Value };
    var rejected = false;
    try { RenderFreeDevEdge.Load(Build(wrong)); }
    catch (InvalidOperationException) { rejected = true; }
    Check(rejected, "DEV edge rejects incompatible configuration: " + bad.Key);
}

DefaultHttpContext EdgeRequest(string host, string[]? proto)
{
    var http = new DefaultHttpContext();
    http.Request.Host = new HostString(host);
    http.Request.Scheme = "http";
    http.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.10");
    if (proto is not null) http.Request.Headers["X-Forwarded-Proto"] = new Microsoft.Extensions.Primitives.StringValues(proto);
    http.Request.Headers["X-Forwarded-For"] = "203.0.113.9";
    http.Request.Headers["X-Forwarded-Host"] = "untrusted.example.invalid";
    return http;
}
var goodEdge = EdgeRequest("ysuper-be-dev.onrender.com", ["https"]);
Check(RenderFreeDevEdge.TryApply(goodEdge.Request) && goodEdge.Request.IsHttps &&
    goodEdge.Request.Host.Value == "ysuper-be-dev.onrender.com" &&
    goodEdge.Connection.RemoteIpAddress.Equals(IPAddress.Parse("192.0.2.10")), "DEV edge only changes scheme, never host or remote address");
foreach (var badProto in new string[]?[] { null, [], ["http"], ["https,http"], ["https","https"], ["HTTPS"], [" https"] })
{
    var badEdge = EdgeRequest("ysuper-be-dev.onrender.com", badProto);
    Check(!RenderFreeDevEdge.TryApply(badEdge.Request) && !badEdge.Request.IsHttps, "DEV edge rejects missing/ambiguous/noncanonical scheme");
}
foreach (var badHost in new[] { "wrong.example.invalid", "ysuper-be-dev.onrender.com:80", "ysuper-be-dev.onrender.com.evil.example.invalid" })
    Check(!RenderFreeDevEdge.TryApply(EdgeRequest(badHost, ["https"]).Request), "DEV edge rejects wrong authority");

const string issuer = "https://127.0.0.1:5298/";
const string insecure = "http://127.0.0.1:5299/";
const string pg = "Host=127.0.0.1;Port=5432;Database=ysuper_ci;Username=ysuper_ci;Password=fixture_only_password";
var pfxPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
using var sign = Create("CI signing", X509KeyUsageFlags.DigitalSignature);
using var enc = Create("CI encryption", X509KeyUsageFlags.KeyEncipherment);
using var dp = Create("CI data protection", X509KeyUsageFlags.KeyEncipherment);
using var signNext = Create("CI signing next", X509KeyUsageFlags.DigitalSignature, validityDays: 180);
using var encNext = Create("CI encryption next", X509KeyUsageFlags.KeyEncipherment, validityDays: 180);
using var dpNext = Create("CI data protection next", X509KeyUsageFlags.KeyEncipherment, validityDays: 180);
using var server = Create("CI TLS only", X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, tls: true);
var config = new Dictionary<string, string?>
{
    ["IdentityServer:Enabled"] = "true",
    ["IdentityServer:Issuer"] = issuer
};
Put(config, "Signing", 0, sign);
Put(config, "Encryption", 0, enc);
Put(config, "DataProtection", 0, dp);
Check(IdentityRuntime.Load(new ConfigurationBuilder().Build()) is null, "disabled by default");
Reject("issuer HTTP", c => c["IdentityServer:Issuer"] = insecure);
Reject("issuer has path", c => c["IdentityServer:Issuer"] = issuer + "bad");
Reject("missing certificate", c => c.Remove("IdentityServer:Signing:0:Pkcs12Base64"));
Reject("password incorrect", c => c["IdentityServer:Signing:0:Password"] = "not-the-fixture-password");
Reject("global trust all", c => c["ASPNETCORE_FORWARDEDHEADERS_ENABLED"] = "true");
Reject("wildcard trusted proxy", c => c["IdentityServer:TrustedProxyAddresses:0"] = "0.0.0.0");
Reject("same private key in different roles", c => Put(c, "DataProtection", 0, enc));
Reject("wrong key usage", c => Put(c, "Signing", 0, enc));
using var expired = Create("CI expired", X509KeyUsageFlags.DigitalSignature, expired: true);
Reject("expired signing cert", c => Put(c, "Signing", 0, expired));

string oldProtected;
using (var runtime = IdentityRuntime.Load(Build(config))!)
{
    await using var app = BuildHost(runtime);
    await app.StartAsync();
    var options = app.Services.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>().CurrentValue;
    Check(options.AccessTokenLifetime == TimeSpan.FromMinutes(15) &&
        options.RefreshTokenLifetime == TimeSpan.FromDays(7) &&
        options.DisableSlidingRefreshTokenExpiration && !options.DisableRollingRefreshTokens &&
        !options.DisableTokenStorage && options.RequireProofKeyForCodeExchange, "policy configured without disabling storage/rolling/PKCE");
    var validation = app.Services.GetRequiredService<IOptionsMonitor<OpenIddictValidationOptions>>().CurrentValue;
    Check(validation.EnableTokenEntryValidation && validation.EnableAuthorizationEntryValidation, "token and authorization status validation configured");

    using var client = CreateClient();
    await Metadata(client, 1);
    using var blocked = await client.PostAsync(issuer + "connect/token", new FormUrlEncodedContent(new Dictionary<string,string>()));
    Check(blocked.StatusCode == HttpStatusCode.NotFound, "grant issuance closed");
    using(var account=await client.GetAsync(issuer+"identity/account"))
        Check(account.StatusCode==HttpStatusCode.NotFound,"account UI closed without user-flow gate");
    using(var script=await client.GetAsync(issuer+"identity/account.js"))
        Check(script.StatusCode==HttpStatusCode.NotFound,"account UI script closed without user-flow gate");
    using var auth = await client.GetAsync(issuer + "connect/authorize");
    Check(auth.StatusCode == HttpStatusCode.NotFound, "authorize closed");
    using var wrongHost = new HttpRequestMessage(HttpMethod.Get, issuer + ".well-known/openid-configuration");
    wrongHost.Headers.Host = "127.0.0.1:5299"; // same TLS name, deliberately wrong authority port
    Check((await client.SendAsync(wrongHost)).StatusCode == HttpStatusCode.BadRequest, "incorrect host rejected");
    using var spoof = new HttpRequestMessage(HttpMethod.Get, insecure + ".well-known/openid-configuration");
    spoof.Headers.Host = "127.0.0.1:5298";
    spoof.Headers.Add("X-Forwarded-Proto", "https");
    Check((await client.SendAsync(spoof)).StatusCode == HttpStatusCode.BadRequest, "untrusted spoofed HTTPS header denied");

    var health = await app.Services.GetRequiredService<HealthCheckService>().CheckHealthAsync();
    Check(health.Entries["identity-key-ring"].Status == HealthStatus.Healthy, "durable encrypted key ring readiness");
    var protection = app.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector("ci.fixture.purpose");
    oldProtected = protection.Protect("opaque CI fixture");
    await using var scope = app.Services.CreateAsyncScope();
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    var entries = await db.DataProtectionKeys.ToListAsync();
    Check(entries.Count > 0 && entries.All(e =>
    {
        var xml = XElement.Parse(e.Xml!);
        return xml.Descendants().Any(x => x.Name.LocalName == "encryptedSecret") &&
            !xml.Descendants().Any(x => x.Name.LocalName == "masterKey");
    }), "data protection key-ring encrypted in PostgreSQL");
    await app.StopAsync();
}

// Restart with a new active protection certificate and retain old decryption cert.
// OpenIddict keeps both signing public keys visible through JWKS during overlap.
var rotated = new Dictionary<string,string?>(config);
Put(rotated, "Signing", 0, signNext); Put(rotated, "Signing", 1, sign);
Put(rotated, "Encryption", 0, encNext); Put(rotated, "Encryption", 1, enc);
Put(rotated, "DataProtection", 0, dpNext); Put(rotated, "DataProtection", 1, dp);
rotated["IdentityServer:TrustedProxyAddresses:0"] = "127.0.0.1";
using (var runtime = IdentityRuntime.Load(Build(rotated))!)
{
    await using var app = BuildHost(runtime);
    await app.StartAsync();
    using var client = CreateClient();
    await Metadata(client, 2);
    using var forwarded = new HttpRequestMessage(HttpMethod.Get, insecure + ".well-known/openid-configuration");
    forwarded.Headers.Host = "127.0.0.1:5298";
    forwarded.Headers.Add("X-Forwarded-Proto", "https");
    Check((await client.SendAsync(forwarded)).StatusCode == HttpStatusCode.OK, "explicitly trusted proxy HTTPS works");
    using var badHost = new HttpRequestMessage(HttpMethod.Get, insecure + ".well-known/openid-configuration");
    badHost.Headers.Host = "untrusted.example.invalid";
    badHost.Headers.Add("X-Forwarded-Proto", "https");
    Check((await client.SendAsync(badHost)).StatusCode == HttpStatusCode.BadRequest, "trusted proxy cannot substitute issuer host");
    var protector = app.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector("ci.fixture.purpose");
    Check(protector.Unprotect(oldProtected) == "opaque CI fixture", "restart and DP certificate rotation retain old protected payload");
    var manager = app.Services.GetRequiredService<IKeyManager>();
    var now = DateTimeOffset.UtcNow;
    manager.CreateNewKey(now.AddMinutes(1), now.AddDays(30));
    await using var scope = app.Services.CreateAsyncScope();
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    Check(await db.DataProtectionKeys.CountAsync() >= 2, "new protected key persisted after rotation");
    Check((await app.Services.GetRequiredService<HealthCheckService>().CheckHealthAsync()).Entries["identity-key-ring"].Status == HealthStatus.Healthy, "key ring readiness after rotation");
    Check((await db.DataProtectionKeys.ToListAsync()).All(e =>
        XElement.Parse(e.Xml!).Descendants().Any(x => x.Name.LocalName == "encryptedSecret")), "new key also encrypted");
    await app.StopAsync();
}

Console.WriteLine("PASS secure OIDC discovery and key rotation without issuance.");

// Actual runtime registration and routing, not the separate IdentityWire test host.
var activation = new Dictionary<string,string?>(rotated);
const string clientId="ysuper-activation-ci";
const string callback="https://127.0.0.1:5299/callback";
var prefix="host-"+Guid.NewGuid().ToString("N");
var emailA=prefix+"-a@example.invalid";
var emailB=prefix+"-b@example.invalid";
activation["IdentityServer:UserFlows:Enabled"]="true";
activation["IdentityServer:UserFlows:ClientId"]=clientId;
activation["IdentityServer:UserFlows:RedirectUri"]=callback;
activation["IdentityServer:UserFlows:TestEmails:0"]=emailA;
activation["IdentityServer:UserFlows:TestEmails:1"]=emailB;
var noParent=new Dictionary<string,string?>(activation){["IdentityServer:Enabled"]="false"};
try { using var impossible=IdentityRuntime.Load(Build(noParent)); throw new Exception("Expected missing parent gate"); }
catch(InvalidOperationException){Console.WriteLine("PASS user flow opt-in requires parent runtime gate");}
var invalidAllow=new Dictionary<string,string?>(activation){["IdentityServer:UserFlows:TestEmails:1"]="not-allowed@real.example"};
try { using var impossible=IdentityRuntime.Load(Build(invalidAllow)); throw new Exception("Expected synthetic allowlist rejection"); }
catch(InvalidOperationException){Console.WriteLine("PASS user flow activation rejects non-synthetic allowlist");}
using(var runtime=IdentityRuntime.Load(Build(activation))!)
{
    try { await using var impossible=BuildHost(runtime); throw new Exception("Expected missing mailbox rejection"); }
    catch(InvalidOperationException){Console.WriteLine("PASS user flow activation fails closed without mailbox adapter");}
    var durableConfig=new Dictionary<string,string?>(activation){["IdentityServer:UserFlows:MailboxMode"]="DurableDev"};
    using var durableRuntime=IdentityRuntime.Load(Build(durableConfig))!;
    await using var adminApp=BuildHost(durableRuntime);
    var runtimePassword=Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    const string runtimeRole="ysuper_runtime_activation_ci";
    var runtimePg=new NpgsqlConnectionStringBuilder(pg){Username=runtimeRole,Password=runtimePassword}.ConnectionString;
    var operatorPassword=Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    var operatorPg=new NpgsqlConnectionStringBuilder(pg){Username=DevMailboxOperator.DatabaseRole,Password=operatorPassword}.ConnectionString;
    Guid roleId;
    await using(var seed=adminApp.Services.CreateAsyncScope())
    {
        var ownerDb=seed.ServiceProvider.GetRequiredService<AppDbContext>();
        await ownerDb.Database.ExecuteSqlRawAsync($"CREATE ROLE {runtimeRole} LOGIN PASSWORD '{runtimePassword}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS");
        await ownerDb.Database.ExecuteSqlRawAsync($"CREATE ROLE ysuper_mailbox_operator LOGIN PASSWORD '{operatorPassword}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS");
        await ownerDb.Database.ExecuteSqlRawAsync("""
            REVOKE CREATE ON SCHEMA public FROM PUBLIC;
            GRANT USAGE ON SCHEMA public TO ysuper_mailbox_operator;
            GRANT SELECT ON "IdentityMailboxOutbox","DataProtectionKeys" TO ysuper_mailbox_operator;
            GRANT UPDATE ("State","Attempts","LeaseId","LeaseUntil","AvailableAt","Ciphertext") ON "IdentityMailboxOutbox" TO ysuper_mailbox_operator;
            GRANT INSERT ("Id","CreatedAt","ExpiresAt","AvailableAt","Ciphertext") ON "IdentityMailboxOutbox" TO ysuper_runtime_activation_ci;
            GRANT USAGE ON SCHEMA public TO ysuper_runtime_activation_ci;
            GRANT SELECT ON "__EFMigrationsHistory","AspNetRoles","OpenIddictApplications","OpenIddictScopes" TO ysuper_runtime_activation_ci;
            GRANT SELECT,INSERT ON "DataProtectionKeys","AspNetUserRoles" TO ysuper_runtime_activation_ci;
            GRANT SELECT,INSERT,UPDATE ON "AspNetUsers","UserProfiles","IdentitySessions","IdentityChallenges",
                "OpenIddictTokens","OpenIddictAuthorizations" TO ysuper_runtime_activation_ci;
            """);
        var roles=seed.ServiceProvider.GetRequiredService<RoleManager<IdentityRole<Guid>>>();
        Check(!await roles.RoleExistsAsync(IdentityAccessPolicy.Customer),"activation disposable Customer role absent");
        var role=new IdentityRole<Guid>{Id=Guid.NewGuid(),Name=IdentityAccessPolicy.Customer};
        Check((await roles.CreateAsync(role)).Succeeded,"activation disposable Customer role seeded");
        roleId=role.Id;
        var clients=seed.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        await clients.CreateAsync(new OpenIddictApplicationDescriptor{
            ClientId=clientId,ClientType=ClientTypes.Public,ConsentType=ConsentTypes.Explicit,
            RedirectUris={new Uri(callback)},
            Permissions={Permissions.Endpoints.Authorization,Permissions.Endpoints.Token,
                Permissions.GrantTypes.AuthorizationCode,Permissions.GrantTypes.RefreshToken,Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope+IdentityAccessPolicy.ReadProfile,Permissions.Prefixes.Scope+IdentityAccessPolicy.WriteProfile},
            Requirements={Requirements.Features.ProofKeyForCodeExchange}
        });
    }
    await using var app=BuildHost(durableRuntime,connection:runtimePg);
    await using var operatorSource=NpgsqlDataSource.Create(operatorPg);
    await using var runtimeSource=NpgsqlDataSource.Create(runtimePg);
    // This separate service provider uses operator credentials and cannot write DP keys.
    var operatorServices=new ServiceCollection();
    operatorServices.AddLogging();
    operatorServices.AddDbContext<AppDbContext>(o=>{o.UseNpgsql(operatorPg);o.UseOpenIddict();});
    operatorServices.AddDataProtection().SetApplicationName("YSuper.Identity:"+issuer)
        .PersistKeysToDbContext<AppDbContext>().UnprotectKeysWithAnyCertificate(dpNext,dp)
        .DisableAutomaticKeyGeneration();
    await using var operatorProvider=operatorServices.BuildServiceProvider();
    var mailbox=new DevMailboxOperator(operatorSource,operatorProvider.GetRequiredService<IDataProtectionProvider>(),durableRuntime.UserFlows!.TestEmails);
    var wrongOperator=new DevMailboxOperator(runtimeSource,operatorProvider.GetRequiredService<IDataProtectionProvider>(),durableRuntime.UserFlows!.TestEmails);
    await app.StartAsync();
    try
    {
        await using(var scope=app.Services.CreateAsyncScope())
        {
            var db=scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var connected=await db.Database.SqlQueryRaw<string>("SELECT current_user::text AS \"Value\"").SingleAsync();
            Check(connected==runtimeRole,"actual host connects using restricted PostgreSQL runtime role");
            foreach(var command in new[]{"CREATE TABLE unauthorized_host_fixture (id integer)",
                "UPDATE \"AspNetRoles\" SET \"Name\"=\"Name\" WHERE false",
                "DELETE FROM \"AspNetUsers\" WHERE false","UPDATE \"__EFMigrationsHistory\" SET \"ProductVersion\"=\"ProductVersion\" WHERE false"})
            {
                try{await db.Database.ExecuteSqlRawAsync(command);throw new Exception("Unexpected runtime privilege.");}
                catch(PostgresException ex) when(ex.SqlState=="42501"){Console.WriteLine("PASS restricted actual runtime denies DDL/admin/delete/history write");}
            }
        }
        await using(var operatorConnection=await operatorSource.OpenConnectionAsync())
        {
            foreach(var sql in new[]{"SELECT * FROM \"AspNetUsers\" LIMIT 0","DELETE FROM \"IdentityMailboxOutbox\" WHERE false",
                "INSERT INTO \"DataProtectionKeys\" (\"FriendlyName\",\"Xml\") VALUES ('forbidden','forbidden')",
                "UPDATE \"IdentityMailboxOutbox\" SET \"ExpiresAt\"=clock_timestamp() WHERE false"})
            {
                await using var command=new NpgsqlCommand(sql,operatorConnection);
                try{await command.ExecuteNonQueryAsync();throw new Exception("Unexpected operator privilege.");}
                catch(PostgresException ex) when(ex.SqlState=="42501"){Console.WriteLine("PASS restricted operator denies account/key writes, delete and expiry override");}
            }
        }
        try{await wrongOperator.ClaimAsync();throw new Exception("Runtime impersonated operator.");}
        catch(UnauthorizedAccessException){Console.WriteLine("PASS mailbox operator boundary rejects runtime login");}
        await using(var scope=app.Services.CreateAsyncScope())
        {
            var db=scope.ServiceProvider.GetRequiredService<AppDbContext>();
            foreach(var sql in new[]{"SELECT * FROM \"IdentityMailboxOutbox\" LIMIT 0","UPDATE \"IdentityMailboxOutbox\" SET \"State\"=3 WHERE false"})
            {
                try{await db.Database.ExecuteSqlRawAsync(sql);throw new Exception("Unexpected writer privilege.");}
                catch(PostgresException ex) when(ex.SqlState=="42501"){Console.WriteLine("PASS mailbox writer cannot read or update outbox");}
            }
        }
        using var a=CreateClient(); using var b=CreateClient(); using var guest=CreateClient();
        var password=Convert.ToHexString(RandomNumberGenerator.GetBytes(24))+"Aa1!";
        var newPassword=Convert.ToHexString(RandomNumberGenerator.GetBytes(24))+"Bb2!";
        Check((await guest.GetAsync(issuer+"api/v1/me")).StatusCode==HttpStatusCode.Unauthorized,"actual host denies anonymous profile");
        // The browser entry shows a credential form only after OpenIddict has accepted the request.
        // No arbitrary redirects or unvalidated client HTML.
        var browserUrl=QueryHelpers.AddQueryString(issuer+"connect/authorize",new Dictionary<string,string?> {
            ["client_id"]=clientId,["redirect_uri"]=callback,["response_type"]="code",["response_mode"]="query",
            ["scope"]="openid profile.read",["state"]="browser-state",["nonce"]="browser-nonce",
            ["code_challenge"]=WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32)),["code_challenge_method"]="S256"});
        using(var request=new HttpRequestMessage(HttpMethod.Get,browserUrl))
        {
            request.Headers.Accept.ParseAdd("text/html");
            using var login=await guest.SendAsync(request);
            var html=await login.Content.ReadAsStringAsync();
            Check(login.StatusCode==HttpStatusCode.OK && login.Content.Headers.ContentType?.MediaType=="text/html" &&
                login.Headers.CacheControl?.NoStore==true && login.Headers.Contains("Content-Security-Policy") &&
                html.Contains("id=\"login\"") && html.Contains("/identity/interaction.js") && !html.Contains("browser-state"),
                "actual browser anonymous login page, no request secrets and strict CSP");
        }
        using(var script=await guest.GetAsync(issuer+"identity/interaction.js"))
            Check(script.StatusCode==HttpStatusCode.OK &&
                (await script.Content.ReadAsStringAsync()).Contains("X-CSRF-TOKEN"),"same-origin login script fetches CSRF");

        using(var account=await guest.GetAsync(issuer+"identity/account?secret=must-not-echo&return=https://evil.example.invalid"))
        {
            var html=await account.Content.ReadAsStringAsync();
            Check(account.StatusCode==HttpStatusCode.OK && account.Content.Headers.ContentType?.MediaType=="text/html" &&
                account.Headers.CacheControl?.NoStore==true && account.Headers.Contains("Content-Security-Policy") &&
                html.Contains("/identity/account.js") && !html.Contains("must-not-echo") && !html.Contains("evil.example.invalid") &&
                new[]{"register","verify","resend","recovery","reset"}.All(id=>html.Contains($"id=\"{id}\" method=\"post\" action=\"/identity/{id}\"")) &&
                Regex.Matches(html,"<fieldset disabled>").Count==5 && html.Contains(new Uri(callback).GetLeftPart(UriPartial.Authority)+"/profile"),
                "account UI gated, all five forms POST-only initially disabled, no reflected URL or challenge, canonical return");
            Check(html.Contains("Mật khẩu (ít nhất 8 ký tự)") && html.Contains("Mật khẩu mới (ít nhất 8 ký tự)") &&
                Regex.Matches(html,"minlength=\"8\"").Count==2 && !html.Contains("minlength=\"12\""),
                "registration and recovery align with actual eight-character policy");
        }
        // Link-driven presentation flow is allowlisted and does not alter the existing POST contracts.
        foreach(var flow in new[]{"register","verify","recovery"})
        {
            using var page=await guest.GetAsync(issuer+"identity/account?flow="+flow);
            var html=await page.Content.ReadAsStringAsync();
            Check(page.IsSuccessStatusCode && html.Contains($"id=\"{flow}-panel\" open") &&
                Regex.Matches(html,"<details id=\u0022(?:register|verify|recovery)-panel\u0022 open>").Count==1,
                "exact account flow opens one panel");
        }
        using(var badFlow=await guest.GetAsync(issuer+"identity/account?flow=evil-marker&flow=recovery"))
        {
            var html=await badFlow.Content.ReadAsStringAsync();
            Check(badFlow.IsSuccessStatusCode && html.Contains("id=\"register-panel\" open") && !html.Contains("evil-marker"),"unknown/duplicate flow defaults safely");
        }
        using(var script=await guest.GetAsync(issuer+"identity/account.js"))
        {
            var js=await script.Content.ReadAsStringAsync();
            Check(script.StatusCode==HttpStatusCode.OK && script.Content.Headers.ContentType?.MediaType=="text/javascript" &&
                js.Contains("X-CSRF-TOKEN") && js.Contains("redirect:'error'") && js.Contains("pagehide") &&
                !js.Contains("localStorage") && !js.Contains("sessionStorage") && !js.Contains("innerHTML"),"safe same-origin account action script");
        }
        using(var csrfLess=await guest.PostAsJsonAsync(issuer+"identity/register",new {email=emailA,password,displayName="A"}))
            Check(csrfLess.StatusCode==HttpStatusCode.BadRequest,"actual registration missing CSRF/origin denied");
        using(var foreign=await Post(guest,"identity/register",new {email="outside@example.invalid",password,displayName="X"}))
            Check(foreign.StatusCode==HttpStatusCode.BadRequest && await mailbox.ClaimAsync() is null,"actual host rejects non-allowlisted registration");
        using(var originWrong=await Post(guest,"identity/register",new {email=emailA,password,displayName="A"},wrongOrigin:true))
            Check(originWrong.StatusCode==HttpStatusCode.BadRequest && await mailbox.ClaimAsync() is null,"actual host rejects cross-origin signup");
        using(var roleOverride=await Post(guest,"identity/register",new {email=emailA,password,displayName="A",role="Admin"}))
            Check(roleOverride.StatusCode==HttpStatusCode.BadRequest && await mailbox.ClaimAsync() is null,"actual registration rejects role override");
        // Remove only the fixture grant to force enqueue failure. The user/challenge transaction must roll back.
        await using(var scope=adminApp.Services.CreateAsyncScope())
        {
            var owner=scope.ServiceProvider.GetRequiredService<AppDbContext>();
            await owner.Database.ExecuteSqlRawAsync("""REVOKE INSERT ("Id","CreatedAt","ExpiresAt","AvailableAt","Ciphertext") ON "IdentityMailboxOutbox" FROM ysuper_runtime_activation_ci""");
            try
            {
                await using var request=app.Services.CreateAsyncScope();
                var accounts=request.ServiceProvider.GetRequiredService<AccountVerificationService>();
                try{await accounts.RegisterCustomerAsync(emailA,password,"Rollback");throw new Exception("Enqueue unexpectedly succeeded.");}
                catch(AccountMailboxUnavailableException){}
                Check(!await owner.Users.AnyAsync(u=>u.Email==emailA),"failed durable enqueue rolls back registration");
            }
            finally{await owner.Database.ExecuteSqlRawAsync("""GRANT INSERT ("Id","CreatedAt","ExpiresAt","AvailableAt","Ciphertext") ON "IdentityMailboxOutbox" TO ysuper_runtime_activation_ci""");}
        }
        foreach(var entry in new[]{(a,emailA,"A"),(b,emailB,"B")})
        {
            using var signup=await Post(entry.Item1,"identity/register",new{email=entry.Item2,password,displayName=entry.Item3});
            Check(signup.StatusCode==HttpStatusCode.Accepted && signup.Headers.CacheControl?.NoStore==true,"actual registration accepted and no-store");
            using var unverified=await Post(entry.Item1,"identity/login",new{email=entry.Item2,password});
            Check(unverified.StatusCode==HttpStatusCode.Unauthorized,"actual login unverified denied");
            if(entry.Item2==emailB)
            {
                // Exercise the same private executable runner and independent read-only XML repository
                // against the real registered user and operator PostgreSQL login. No proof in CI logs.
                var temp=Directory.CreateTempSubdirectory("ysuper-mailbox-ci-");
                try
                {
                    var path0=Path.Combine(temp.FullName,"dp-current.pfx");
                    var path1=Path.Combine(temp.FullName,"dp-old.pfx");
                    var wrongPath=Path.Combine(temp.FullName,"wrong-dp.pfx");
                    File.WriteAllBytes(path0,dpNext.Export(X509ContentType.Pkcs12,pfxPassword));
                    File.WriteAllBytes(path1,dp.Export(X509ContentType.Pkcs12,pfxPassword));
                    File.WriteAllBytes(wrongPath,enc.Export(X509ContentType.Pkcs12,pfxPassword));
                    var settings=new Dictionary<string,string?> {
                        ["YSUPER_MAILBOX_TARGET"]="ci",["GITHUB_ACTIONS"]="true",
                        ["YSUPER_MAILBOX_OPERATOR_PASSWORD"]=operatorPassword,
                        ["YSUPER_MAILBOX_TEST_EMAILS"]=emailA+","+emailB,
                        ["YSUPER_MAILBOX_DP_PFX_0"]=path0,["YSUPER_MAILBOX_DP_PASSWORD_0"]=pfxPassword,
                        ["YSUPER_MAILBOX_DP_PFX_1"]=path1,["YSUPER_MAILBOX_DP_PASSWORD_1"]=pfxPassword
                    };
                    string? Env(string key)=>settings.GetValueOrDefault(key);
                    var redirected=new FixtureOperatorTerminal(false);
                    Check(await OperatorCli.RunAsync(["claim"],_=>throw new Exception("Must not read config"),redirected)==2 &&
                        redirected.Reveals.Count==0,"CLI noninteractive claim denied before config/DB access");
                    var cancel=new FixtureOperatorTerminal(true,"NO");
                    Check(await OperatorCli.RunAsync(["claim"],Env,cancel)==0 && cancel.Reveals.Count==0,
                        "CLI explicit human reveal confirmation required");
                    var wrong=new FixtureOperatorTerminal(true,"REVEAL");
                    settings["YSUPER_MAILBOX_DP_PFX_0"]=wrongPath;
                    settings["YSUPER_MAILBOX_DP_PFX_1"]=null;
                    settings["YSUPER_MAILBOX_DP_PASSWORD_1"]=null;
                    Check(await OperatorCli.RunAsync(["claim"],Env,wrong)==1 && wrong.Reveals.Count==0 &&
                        wrong.Audits.Single().Contains("outcome=failed"),"wrong DP cert fails before proof reveal");
                    settings["YSUPER_MAILBOX_DP_PFX_0"]=path0;
                    settings["YSUPER_MAILBOX_DP_PFX_1"]=path1;
                    settings["YSUPER_MAILBOX_DP_PASSWORD_1"]=pfxPassword;
                    var status=new FixtureOperatorTerminal(false);
                    Check(await OperatorCli.RunAsync(["status"],Env,status)==0 &&
                        status.Lines.Single().Contains("pending=1 leased=0") && status.Reveals.Count==0,
                        "CLI status is aggregate only; no lease on cancelled/invalid cert");
                    var terminal=new FixtureOperatorTerminal(true,"REVEAL","ACK");
                    Check(await OperatorCli.RunAsync(["claim"],Env,terminal)==0 &&
                        terminal.Reveals.Count==4 && terminal.Reveals[0]=="Recipient: "+emailB,
                        "CLI decrypts with separate read-only DP repository and commits ACK");
                    var challenge=Guid.Parse(terminal.Reveals.Single(x=>x.StartsWith("Challenge: "))[11..]);
                    var secret=terminal.Reveals.Single(x=>x.StartsWith("Proof: "))[7..];
                    Check(!terminal.Audits.Concat(terminal.Lines).Any(x=>x.Contains(secret)||x.Contains(emailB)||
                        x.Contains(challenge.ToString("D"))||x.Contains(operatorPassword)||x.Contains(pfxPassword)),
                        "CLI audit and ordinary output omit recipient, challenge, proof, credentials");
                    using var verifyCli=await Post(entry.Item1,"identity/verify",new{challengeId=challenge,secret,password});
                    Check(verifyCli.StatusCode==HttpStatusCode.NoContent,"actual HTTPS verifies CLI handoff proof");
                    using var loginCli=await Post(entry.Item1,"identity/login",new{email=entry.Item2,password});
                    Check(loginCli.StatusCode==HttpStatusCode.NoContent,"actual CLI-verified account login passes");
                    Check(await mailbox.ClaimAsync() is null,"CLI completion is durable and not redelivered");
                }
                finally{temp.Delete(true);}
                continue;
            }
            var proof=await mailbox.ClaimAsync() ?? throw new Exception("Missing durable proof.");
            Check(proof.Recipient==entry.Item2 && proof.Kind==1 && proof.ChallengeId==proof.MessageId,"operator decrypted correct verification proof");
            Check(await mailbox.ClaimAsync() is null,"concurrent claim cannot see leased message");
            Check(!await mailbox.CompleteAsync(proof.MessageId,Guid.NewGuid()),"wrong lease cannot acknowledge");
            await using(var scope=adminApp.Services.CreateAsyncScope())
            {
                var owner=scope.ServiceProvider.GetRequiredService<AppDbContext>();
                var cipher=await owner.Database.SqlQuery<string>($"""SELECT "Ciphertext" AS "Value" FROM "IdentityMailboxOutbox" WHERE "Id"={proof.MessageId}""").SingleAsync();
                Check(!cipher.Contains(entry.Item2) && !cipher.Contains(proof.Secret!),"ciphertext stores neither address nor proof in plaintext");
                Check(await mailbox.RetryAsync(proof.MessageId,proof.LeaseId),"retry scheduled");
                Check(await mailbox.ClaimAsync() is null,"retry backoff enforced");
                await owner.Database.ExecuteSqlInterpolatedAsync($"""UPDATE "IdentityMailboxOutbox" SET "AvailableAt"=clock_timestamp()-interval '1 second' WHERE "Id"={proof.MessageId}""");
            }
            var retry=await mailbox.ClaimAsync() ?? throw new Exception("Missing retried proof.");
            Check(retry.MessageId==proof.MessageId && retry.Secret==proof.Secret && retry.LeaseId!=proof.LeaseId,
                "retry preserves message id and payload, issues new lease");
            Check(!await mailbox.CompleteAsync(proof.MessageId,proof.LeaseId) && await mailbox.CompleteAsync(retry.MessageId,retry.LeaseId)
                && !await mailbox.CompleteAsync(retry.MessageId,retry.LeaseId),"stale and repeated acknowledgement cannot mutate");
            Check(await mailbox.ClaimAsync() is null,"acknowledged message not redelivered");
            using var verify=await Post(entry.Item1,"identity/verify",new{challengeId=proof.ChallengeId,secret=proof.Secret,password});
            Check(verify.StatusCode==HttpStatusCode.NoContent,"actual verify consumed mailbox challenge");
            using var login=await Post(entry.Item1,"identity/login",new{email=entry.Item2,password});
            Check(login.StatusCode==HttpStatusCode.NoContent,"actual login secure interaction cookie issued");
        }
        var tokenA=await Issue(a,true);
        var tokenB=await Issue(b,false);
        using(var reentry=new HttpRequestMessage(HttpMethod.Get,browserUrl))
        {
            reentry.Headers.Accept.ParseAdd("text/html");
            using var loginAgain=await a.SendAsync(reentry);
            Check(loginAgain.StatusCode==HttpStatusCode.OK &&
                (await loginAgain.Content.ReadAsStringAsync()).Contains("identity/interaction.js"),
                "browser reentry of a previously bound session requires fresh authentication");
        }
        using var webClient=CreateClient();
        using(var webLogin=await Post(webClient,"identity/login",new{email=emailA,password}))
            Check(webLogin.StatusCode==HttpStatusCode.NoContent,"fresh browser login creates separate interaction");
        var web=await Issue(webClient,true,true);
        using(var webProfile=await SendBearer(webClient,HttpMethod.Get,"api/v1/me",web.Access))
            Check(webProfile.StatusCode==HttpStatusCode.OK,"browser read-only client obtains actual profile");
        using(var webPatch=await SendBearer(webClient,HttpMethod.Patch,"api/v1/me",web.Access,new{displayName="Forbidden",version=Guid.NewGuid()}))
            Check(webPatch.StatusCode==HttpStatusCode.Forbidden,"browser read-only grant denies profile write");
        using var viewA=await SendBearer(a,HttpMethod.Get,"api/v1/me",tokenA.Access);
        using var viewB=await SendBearer(b,HttpMethod.Get,"api/v1/me",tokenB.Access);
        Check(viewA.StatusCode==HttpStatusCode.OK && viewB.StatusCode==HttpStatusCode.OK &&
            viewA.Headers.CacheControl?.NoStore==true,"actual host protected profiles returned");
        using var ja=JsonDocument.Parse(await viewA.Content.ReadAsStringAsync());
        using var jb=JsonDocument.Parse(await viewB.Content.ReadAsStringAsync());
        var subjectA=ja.RootElement.GetProperty("subject").GetGuid();
        var subjectB=jb.RootElement.GetProperty("subject").GetGuid();
        var versionA=ja.RootElement.GetProperty("version").GetGuid();
        Check(subjectA!=subjectB && ja.RootElement.GetProperty("displayName").GetString()=="A" &&
            jb.RootElement.GetProperty("displayName").GetString()=="B","actual account isolation");
        // Actual proof authenticates ONLY logout, remains valid through token rotation and cannot revoke the other account.
        using var proofFamilyClient=CreateClient();
        using(var proofLogin=await Post(proofFamilyClient,"identity/login",new{email=emailA,password}))
            Check(proofLogin.StatusCode==HttpStatusCode.NoContent,"fresh independent proof family");
        var proofFamily=await Issue(proofFamilyClient,false);
        using var proofResponse=await SendBearer(proofFamilyClient,HttpMethod.Get,"api/v1/me/web-session",proofFamily.Access);
        Check(proofResponse.StatusCode==HttpStatusCode.OK && proofResponse.Headers.CacheControl?.NoStore==true,
            "server-only web-session capability and absolute provider deadline");
        using var proofDoc=JsonDocument.Parse(await proofResponse.Content.ReadAsStringAsync());
        var revokeProof=proofDoc.RootElement.GetProperty("revocationProof").GetString()!;
        Check(revokeProof.Length is >32 and <=4096 && proofDoc.RootElement.GetProperty("subject").GetGuid()==subjectA &&
            proofDoc.RootElement.GetProperty("sessionExpiresAt").GetInt64() <= DateTimeOffset.UtcNow.AddDays(7).ToUnixTimeSeconds(),
            "revocation proof binds exact subject and absolute session deadline");
        using var proofClient=CreateClient();
        using(var misuse=await SendBearer(proofClient,HttpMethod.Get,"api/v1/me",revokeProof))
            Check(misuse.StatusCode==HttpStatusCode.Unauthorized,"revocation proof is not access token");
        using(var tampered=new HttpRequestMessage(HttpMethod.Post,issuer+"api/v1/me/revoke-web-session"))
        {
            tampered.Headers.Authorization=new AuthenticationHeaderValue("YSuper-Session-Revoke",revokeProof+"x");
            using var rejected=await proofClient.SendAsync(tampered);
            Check(rejected.StatusCode==HttpStatusCode.Unauthorized,"tampered family revocation proof denied");
        }
        using var overridePatch=await SendBearer(a,HttpMethod.Patch,"api/v1/me",tokenA.Access,new{displayName="X",version=versionA,userId=subjectB});
        Check(overridePatch.StatusCode==HttpStatusCode.BadRequest,"actual profile rejects owner override");
        using var patch=await SendBearer(a,HttpMethod.Patch,"api/v1/me",tokenA.Access,new{displayName="A changed",version=versionA});
        Check(patch.StatusCode==HttpStatusCode.OK,"actual scoped profile write");
        using var stale=await SendBearer(a,HttpMethod.Patch,"api/v1/me",tokenA.Access,new{displayName="Stale",version=versionA});
        Check(stale.StatusCode==HttpStatusCode.Conflict,"actual profile stale conflicts");
        using(var refresh=await proofClient.PostAsync(issuer+"connect/token",new FormUrlEncodedContent(new Dictionary<string,string>{
            ["grant_type"]="refresh_token",["client_id"]=clientId,["refresh_token"]=proofFamily.Refresh})))
        {
            Check(refresh.StatusCode==HttpStatusCode.OK,"actual refresh rotates before independent family revocation");
            using var refreshed=JsonDocument.Parse(await refresh.Content.ReadAsStringAsync());
            var newAccess=refreshed.RootElement.GetProperty("access_token").GetString()!;
            var newRefresh=refreshed.RootElement.GetProperty("refresh_token").GetString()!;
            Check(newRefresh!=proofFamily.Refresh,"actual refreshed token rotates");
            using var revoke=new HttpRequestMessage(HttpMethod.Post,issuer+"api/v1/me/revoke-web-session");
            revoke.Headers.Authorization=new AuthenticationHeaderValue("YSuper-Session-Revoke",revokeProof);
            using var revoked=await proofClient.SendAsync(revoke);
            Check(revoked.StatusCode==HttpStatusCode.NoContent,"family revoked without bearer access token after rotation");
            Check((await SendBearer(proofClient,HttpMethod.Get,"api/v1/me",newAccess)).StatusCode==HttpStatusCode.Unauthorized &&
                (await SendBearer(b,HttpMethod.Get,"api/v1/me",tokenB.Access)).StatusCode==HttpStatusCode.OK &&
                (await SendBearer(a,HttpMethod.Get,"api/v1/me",tokenA.Access)).StatusCode==HttpStatusCode.OK,
                "rotated family revoked; other account and sibling session unaffected");
            using var replayRefresh=await proofClient.PostAsync(issuer+"connect/token",new FormUrlEncodedContent(new Dictionary<string,string>{
                ["grant_type"]="refresh_token",["client_id"]=clientId,["refresh_token"]=newRefresh}));
            Check(replayRefresh.StatusCode==HttpStatusCode.BadRequest,"revoked refresh cannot be redeemed");
        }
        using var logout=await SendBearer(b,HttpMethod.Post,"api/v1/me/logout",tokenB.Access);
        Check(logout.StatusCode==HttpStatusCode.NoContent &&
            (await SendBearer(b,HttpMethod.Get,"api/v1/me",tokenB.Access)).StatusCode==HttpStatusCode.Unauthorized,
            "actual logout revokes exact grant");
        using var recoveryClient=CreateClient();
        using var recovery=await Post(recoveryClient,"identity/recovery",new{email=emailA});
        Check(recovery.StatusCode==HttpStatusCode.Accepted,"actual recovery generic accepted");
        var reset=await mailbox.ClaimAsync() ?? throw new Exception("Missing durable recovery proof.");
        Check(reset.Recipient==emailA && reset.Kind==2 && await mailbox.CompleteAsync(reset.MessageId,reset.LeaseId),"operator consumes recovery message");
        using var changed=await Post(recoveryClient,"identity/reset",new{challengeId=reset.ChallengeId,secret=reset.Secret,password=newPassword});
        Check(changed.StatusCode==HttpStatusCode.NoContent &&
            (await SendBearer(a,HttpMethod.Get,"api/v1/me",tokenA.Access)).StatusCode==HttpStatusCode.Unauthorized,
            "actual recovery resets password and revokes prior access");
        using var replay=await Post(recoveryClient,"identity/reset",new{challengeId=reset.ChallengeId,secret=reset.Secret,password=newPassword});
        Check(replay.StatusCode==HttpStatusCode.BadRequest,"actual recovery challenge replay denied");
        using var old=await Post(recoveryClient,"identity/login",new{email=emailA,password});
        using var fresh=await Post(recoveryClient,"identity/login",new{email=emailA,password=newPassword});
        Check(old.StatusCode==HttpStatusCode.Unauthorized && fresh.StatusCode==HttpStatusCode.NoContent,"actual old password denied/new login accepted");
        var notice=await mailbox.ClaimAsync() ?? throw new Exception("Missing password-change notice.");
        Check(notice.Kind==3 && notice.Secret is null && notice.ChallengeId is null && notice.Recipient==emailA,
            "durable password-change notice contains no proof");
        // Simulate crashed worker / elapsed expiry using only the disposable fixture owner.
        await using(var scope=adminApp.Services.CreateAsyncScope())
        {
            var owner=scope.ServiceProvider.GetRequiredService<AppDbContext>();
            await owner.Database.ExecuteSqlInterpolatedAsync($"""UPDATE "IdentityMailboxOutbox" SET "LeaseUntil"=clock_timestamp()-interval '1 second' WHERE "Id"={notice.MessageId}""");
            var recovered=await mailbox.ClaimAsync() ?? throw new Exception("Lost message after lease expiry.");
            Check(recovered.MessageId==notice.MessageId && recovered.LeaseId!=notice.LeaseId,"expired lease recovered after worker loss");
            await owner.Database.ExecuteSqlInterpolatedAsync($"""UPDATE "IdentityMailboxOutbox" SET "CreatedAt"=clock_timestamp()-interval '2 minutes', "ExpiresAt"=clock_timestamp()-interval '1 minute' WHERE "Id"={notice.MessageId}""");
            Check(await mailbox.ExpireAsync()==1 && await mailbox.ClaimAsync() is null,"expired message purged and no longer claimable");
            Check(!await mailbox.CompleteAsync(recovered.MessageId,recovered.LeaseId),"expired message cannot be acknowledged");
            Check(await owner.Database.SqlQueryRaw<int>("SELECT count(*)::int AS \"Value\" FROM \"IdentityMailboxOutbox\" WHERE \"Ciphertext\" IS NOT NULL").SingleAsync()==0,
                "completed and expired records scrubbed of ciphertext");
        }
        // Idempotent enqueue and bounded retry exhaustion in a dedicated fixture transaction.
        var duplicateId=Guid.NewGuid();
        var duplicateSecret=Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await using(var scope=app.Services.CreateAsyncScope())
        {
            var db=scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var writer=scope.ServiceProvider.GetRequiredService<IAccountVerificationMailbox>();
            var expires=DateTimeOffset.UtcNow.AddMinutes(5);
            try{await writer.DeliverAsync(emailA,IdentityChallengeKind.VerifyEmail,duplicateId,duplicateSecret,expires,default);throw new Exception("Enqueue outside transaction.");}
            catch(AccountMailboxUnavailableException){Console.WriteLine("PASS outbox rejects enqueue outside transaction");}
            await using var tx=await db.Database.BeginTransactionAsync();
            await writer.DeliverAsync(emailA,IdentityChallengeKind.VerifyEmail,duplicateId,duplicateSecret,expires,default);
            await writer.DeliverAsync(emailA,IdentityChallengeKind.VerifyEmail,duplicateId,Convert.ToHexString(RandomNumberGenerator.GetBytes(32)),expires,default);
            await tx.CommitAsync();
        }
        for(int attempt=1;attempt<=5;attempt++)
        {
            var pending=await mailbox.ClaimAsync() ?? throw new Exception("Expected retryable message.");
            Check(pending.MessageId==duplicateId && pending.Secret==duplicateSecret,"duplicate enqueue preserves original payload");
            Check(await mailbox.RetryAsync(pending.MessageId,pending.LeaseId),"bounded retry acknowledged");
            await using var scope=adminApp.Services.CreateAsyncScope();
            var owner=scope.ServiceProvider.GetRequiredService<AppDbContext>();
            await owner.Database.ExecuteSqlInterpolatedAsync($"""UPDATE "IdentityMailboxOutbox" SET "AvailableAt"=clock_timestamp()-interval '1 second' WHERE "Id"={duplicateId}""");
        }
        Check(await mailbox.ClaimAsync() is null,"five attempts exhaust retry budget");
        // 101 disposable expired rows, active row left unchanged; operator can only scrub 100 per call.
        await using(var scope=adminApp.Services.CreateAsyncScope())
        {
            var owner=scope.ServiceProvider.GetRequiredService<AppDbContext>();
            await owner.Database.ExecuteSqlRawAsync("""
                INSERT INTO public."IdentityMailboxOutbox" ("Id","CreatedAt","ExpiresAt","AvailableAt","Ciphertext")
                SELECT gen_random_uuid(),clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour',
                    clock_timestamp()-interval '2 hours','fixture-cipher' FROM generate_series(1,101);
                INSERT INTO public."IdentityMailboxOutbox" ("Id","CreatedAt","ExpiresAt","AvailableAt","Ciphertext")
                VALUES(gen_random_uuid(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp(),'fixture-active');
                
                """);
            string? SweepEnv(string key)=>key switch{
                "YSUPER_MAILBOX_TARGET"=>"ci","GITHUB_ACTIONS"=>"true","YSUPER_MAILBOX_OPERATOR_PASSWORD"=>operatorPassword,_=>null};
            var sweep=new FixtureOperatorTerminal(false);
            Check(await OperatorCli.RunAsync(["sweep"],SweepEnv,sweep)==0 && sweep.Lines.Single()=="scrubbed=100 batch_limit=100",
                "CLI sweep caps at 100 and does not require decryption certificate");
            Check(await mailbox.ExpireAsync()==1 && await mailbox.ExpireAsync()==0,"next bounded sweep completes remaining row idempotently");
            Check(await owner.Database.SqlQueryRaw<int>("SELECT count(*)::int AS \"Value\" FROM public.\"IdentityMailboxOutbox\" WHERE \"Ciphertext\"='fixture-cipher'").SingleAsync()==0,
                "all expired ciphertext scrubbed in bounded batches");
            var stats=await DevMailboxOperator.StatusAsync(operatorSource);
            Check(stats.RetentionEligible==0 && stats.Pending==1,"newly scrubbed tombstones retained; active message unchanged");
        }
        Console.WriteLine("PASS actual gated runtime host signup, verification, consent request binding, token, profile, logout and recovery");
    }
    finally
    {
        await app.StopAsync();
        await using var cleanup=adminApp.Services.CreateAsyncScope();
        var clients=cleanup.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var client=await clients.FindByClientIdAsync(clientId);
        if(client is not null) await clients.DeleteAsync(client);
        var db=cleanup.ServiceProvider.GetRequiredService<AppDbContext>();
        await db.Users.Where(u=>u.Email==emailA||u.Email==emailB).ExecuteDeleteAsync();
        await db.Roles.Where(r=>r.Id==roleId).ExecuteDeleteAsync();
        await db.Database.ExecuteSqlRawAsync("""DELETE FROM "IdentityMailboxOutbox";""");
        NpgsqlConnection.ClearAllPools();
        await db.Database.ExecuteSqlRawAsync("DROP OWNED BY ysuper_runtime_activation_ci; DROP ROLE ysuper_runtime_activation_ci; DROP OWNED BY ysuper_mailbox_operator; DROP ROLE ysuper_mailbox_operator;");

    }
    async Task<HttpResponseMessage> Post(HttpClient http,string path,object payload,bool wrongOrigin=false)
    {
        using var meta=JsonDocument.Parse(await http.GetStringAsync(issuer+"identity/csrf"));
        using var req=new HttpRequestMessage(HttpMethod.Post,issuer+path){Content=JsonContent.Create(payload)};
        req.Headers.Add("Origin",wrongOrigin?"https://untrusted.example.invalid":issuer.TrimEnd('/'));
        req.Headers.Add("X-CSRF-TOKEN",meta.RootElement.GetProperty("csrf").GetString());
        return await http.SendAsync(req);
    }
    async Task<(string Access,string Refresh)> Issue(HttpClient client,bool negative,bool readOnly=false)
    {
        var verifier=WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(48));
        var challenge=WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        var form=new Dictionary<string,string>{
            ["client_id"]=clientId,["redirect_uri"]=callback,["response_type"]="code",
            ["scope"]=readOnly?"openid profile.read":"openid offline_access profile.read profile.write",["state"]="actual-state",["nonce"]="actual-nonce",
            ["code_challenge"]=challenge,["code_challenge_method"]="S256"};
        using var get=await client.GetAsync(QueryHelpers.AddQueryString(issuer+"connect/authorize",form.ToDictionary(x=>x.Key,x=>(string?)x.Value)));
        Check(get.StatusCode==HttpStatusCode.OK && get.Headers.Location is null,"actual authorize GET is read-only");
        using var meta=JsonDocument.Parse(await get.Content.ReadAsStringAsync());
        var proof=meta.RootElement.GetProperty("consent").GetString();
        var csrf=meta.RootElement.GetProperty("csrf").GetString();
        async Task<HttpResponseMessage> Consent(Dictionary<string,string> values,string? ticket)
        {
            using var req=new HttpRequestMessage(HttpMethod.Post,issuer+"connect/authorize"){Content=new FormUrlEncodedContent(values)};
            req.Headers.Add("Origin",issuer.TrimEnd('/'));
            req.Headers.Add("X-CSRF-TOKEN",csrf);
            if(ticket is not null)req.Headers.Add("X-YSUPER-CONSENT",ticket);
            return await client.SendAsync(req);
        }
        if(negative)
        {
            using var missing=await Consent(form,null);
            Check(!HasCode(missing),"actual consent missing request binding denied");
            var altered=new Dictionary<string,string>(form){["state"]="substituted-state"};
            using var substituted=await Consent(altered,proof);
            Check(!HasCode(substituted),"actual consent altered state denied");
        }
        async Task<HttpResponseMessage> BrowserConsent()
        {
            var url=QueryHelpers.AddQueryString(issuer+"connect/authorize",form.ToDictionary(x=>x.Key,x=>(string?)x.Value));
            using var request=new HttpRequestMessage(HttpMethod.Get,url);
            request.Headers.Accept.ParseAdd("text/html");
            using var response=await client.SendAsync(request);
            var html=await response.Content.ReadAsStringAsync();
            Check(response.StatusCode==HttpStatusCode.OK && response.Content.Headers.ContentType?.MediaType=="text/html" &&
                response.Headers.CacheControl?.NoStore==true && response.Headers.Contains("Content-Security-Policy") &&
                !html.Contains("<script") && html.Contains("value=\"approve\"") && html.Contains("value=\"deny\""),
                "actual authenticated consent HTML protected by CSP, no inline JS, explicit approve/deny");
            var fields=Regex.Matches(html,"""<input type="hidden" name="([^"]+)" value="([^"]*)">""")
                .Cast<Match>().ToDictionary(m=>WebUtility.HtmlDecode(m.Groups[1].Value),m=>WebUtility.HtmlDecode(m.Groups[2].Value));
            Check(form.All(x=>fields.GetValueOrDefault(x.Key)==x.Value) &&
                fields.ContainsKey("__RequestVerificationToken") && fields.ContainsKey(IdentityInteractionPage.ProofField),
                "browser HTML carries exact OIDC parameters with form CSRF and protected consent");
            async Task<HttpResponseMessage> Submit(Dictionary<string,string> values,string origin)
            {
                using var post=new HttpRequestMessage(HttpMethod.Post,issuer+"connect/authorize"){Content=new FormUrlEncodedContent(values)};
                post.Headers.Add("Origin",origin);return await client.SendAsync(post);
            }
            fields[IdentityInteractionPage.DecisionField]="approve";
            using(var foreign=await Submit(fields,"https://untrusted.example.invalid"))
                Check(!HasCode(foreign),"browser cross-origin consent rejected");
            var changed=new Dictionary<string,string>(fields){["nonce"]="changed-nonce"};
            using(var wrong=await Submit(changed,issuer.TrimEnd('/')))
                Check(!HasCode(wrong),"browser altered nonce rejected");
            var denied=new Dictionary<string,string>(fields){[IdentityInteractionPage.DecisionField]="deny"};
            using(var deny=await Submit(denied,issuer.TrimEnd('/')))
                Check(!HasCode(deny) && deny.Headers.Location is Uri redirect &&
                    QueryHelpers.ParseQuery(redirect.Query)["error"]=="access_denied","browser explicit denial returns no code");
            return await Submit(fields,issuer.TrimEnd('/'));
        }
        using var consent=negative?await BrowserConsent():await Consent(form,proof);
        Check(HasCode(consent),"actual consent bound to exact request issues code");
        var code=QueryHelpers.ParseQuery(consent.Headers.Location!.Query)["code"].ToString();
        using var response=await client.PostAsync(issuer+"connect/token",new FormUrlEncodedContent(new Dictionary<string,string>{
            ["grant_type"]="authorization_code",["client_id"]=clientId,["redirect_uri"]=callback,
            ["code"]=code,["code_verifier"]=verifier}));
        Check(response.StatusCode==HttpStatusCode.OK,"actual token endpoint exchanges code");
        using var json=JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Check(json.RootElement.GetProperty("expires_in").GetInt32() is >0 and <=900,"actual access token <=15 minutes");
        var accessToken=json.RootElement.GetProperty("access_token").GetString()!;
        if(readOnly)
        {
            Check(!json.RootElement.TryGetProperty("refresh_token",out _),"browser read-only grant never issues refresh token");
            var jwt=json.RootElement.GetProperty("id_token").GetString()!.Split('.');
            Check(jwt.Length==3,"browser ID token is a signed compact JWT");
            using var header=JsonDocument.Parse(WebEncoders.Base64UrlDecode(jwt[0]));
            using var claims=JsonDocument.Parse(WebEncoders.Base64UrlDecode(jwt[1]));
            Check(header.RootElement.GetProperty("alg").GetString()=="RS256" &&
                !string.IsNullOrWhiteSpace(header.RootElement.GetProperty("kid").GetString()) &&
                claims.RootElement.GetProperty("nonce").GetString()=="actual-nonce" &&
                claims.RootElement.GetProperty("iss").GetString()==issuer &&
                Guid.TryParse(claims.RootElement.GetProperty("sub").GetString(),out _),
                "actual ID token matches BFF issuer/nonce/subject/RS256 contract");
            var bytes=JsonSerializer.SerializeToUtf8Bytes(new {
                access=accessToken,sub=claims.RootElement.GetProperty("sub").GetString(),exp=DateTimeOffset.UtcNow.ToUnixTimeSeconds()
            }).Length+28;
            Check((bytes*4+2)/3<=3800,"actual encrypted access-only cookie fits BFF size budget");
            return(accessToken,string.Empty);
        }
        return(accessToken,json.RootElement.GetProperty("refresh_token").GetString()!);
    }
    static bool HasCode(HttpResponseMessage reply)=> (int)reply.StatusCode<500 && reply.Headers.Location is Uri uri &&
        uri.IsAbsoluteUri && QueryHelpers.ParseQuery(uri.Query).ContainsKey("code");
    async Task<HttpResponseMessage> SendBearer(HttpClient client,HttpMethod method,string path,string token,object? payload=null)
    {
        using var req=new HttpRequestMessage(method,issuer+path);
        req.Headers.Authorization=new AuthenticationHeaderValue("Bearer",token);
        if(payload is not null)req.Content=JsonContent.Create(payload);
        return await client.SendAsync(req);
    }
}


IConfiguration Build(Dictionary<string,string?> values) => new ConfigurationBuilder().AddInMemoryCollection(values).Build();
void Put(Dictionary<string,string?> values, string role, int index, X509Certificate2 cert)
{
    values[$"IdentityServer:{role}:{index}:Pkcs12Base64"] = Convert.ToBase64String(cert.Export(X509ContentType.Pfx,pfxPassword));
    values[$"IdentityServer:{role}:{index}:Password"] = pfxPassword;
}
void Reject(string label, Action<Dictionary<string,string?>> edit)
{
    var values = new Dictionary<string,string?>(config);
    edit(values);
    try { using var unexpected = IdentityRuntime.Load(Build(values)); }
    catch (InvalidOperationException) { Console.WriteLine("PASS reject " + label); return; }
    throw new InvalidOperationException("Expected rejection: " + label);
}
WebApplication BuildHost(IdentityRuntime runtime,ActivationMailbox? mailbox=null,string? connection=null)
{
    var builder = WebApplication.CreateBuilder();
    builder.Logging.ClearProviders(); // never record fixture secret material or protocol bodies
    builder.WebHost.ConfigureKestrel(o =>
    {
        o.Listen(IPAddress.Loopback, 5298, l => l.UseHttps(server));
        o.Listen(IPAddress.Loopback, 5299);
    });
    builder.Services.AddDbContext<AppDbContext>(o => { o.UseNpgsql(connection??pg); o.UseOpenIddict(); });
    builder.Services.AddIdentityFoundation();
    if(mailbox is not null) builder.Services.AddSingleton<IAccountVerificationMailbox>(mailbox);
    runtime.Register(builder.Services);
    var app = builder.Build();
    runtime.ApplyTransportBoundary(app);
    app.UseAuthentication();
    app.UseAuthorization();
    runtime.MapUserFlows(app);
    app.MapGet("/fixture/alive", () => Results.Ok());
    return app;
}
HttpClient CreateClient()
{
    var handler = new HttpClientHandler
    {
        AllowAutoRedirect = false,
        ServerCertificateCustomValidationCallback = (_, certificate, _, errors) =>
            certificate is not null && certificate.GetCertHashString(HashAlgorithmName.SHA256) == server.GetCertHashString(HashAlgorithmName.SHA256) &&
            !errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch) &&
            !errors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable)
    };
    return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
}
async Task Metadata(HttpClient client, int expectedSigningKeys)
{
    using var response = await client.GetAsync(issuer + ".well-known/openid-configuration");
    Check(response.StatusCode == HttpStatusCode.OK, "HTTPS discovery succeeds");
    using var metadata = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
    var root = metadata.RootElement;
    Check(root.GetProperty("issuer").GetString() == issuer, "issuer exact");
    Check(root.GetProperty("authorization_endpoint").GetString() == issuer + "connect/authorize" &&
        root.GetProperty("token_endpoint").GetString() == issuer + "connect/token", "canonical advertised endpoints");
    Check(root.GetProperty("code_challenge_methods_supported").EnumerateArray().Any(x => x.GetString() == "S256"), "PKCE S256 advertised");
    var jwksUri = root.GetProperty("jwks_uri").GetString()!;
    Check(jwksUri.StartsWith(issuer+".well-known/", StringComparison.Ordinal), "same-origin JWKS");
    Check(root.GetProperty("id_token_signing_alg_values_supported").EnumerateArray().Any(x=>x.GetString()=="RS256"),
        "RS256 ID token signing advertised");
    using var jwks = JsonDocument.Parse(await client.GetStringAsync(jwksUri));
    var keys = jwks.RootElement.GetProperty("keys").EnumerateArray().ToArray();
    var signingKeys = keys.Where(k => k.TryGetProperty("use", out var use) && use.GetString() == "sig").ToArray();
    Check(signingKeys.Length == expectedSigningKeys && signingKeys.All(k =>
        k.GetProperty("kty").GetString() == "RSA" && k.TryGetProperty("n", out _) &&
        !k.TryGetProperty("d", out _) && !k.TryGetProperty("p", out _) && !k.TryGetProperty("q", out _)),
        "expected signing JWKS public-only keys");
}
static X509Certificate2 Create(string name, X509KeyUsageFlags usage, bool tls = false, int validityDays = 90, bool expired = false)
{
    using var rsa = RSA.Create(2048);
    var request = new CertificateRequest("CN=" + name,rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(usage,true));
    request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey,false));
    if (tls)
    {
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") },false));
    }
    return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(expired ? -10 : -1),
        DateTimeOffset.UtcNow.AddDays(expired ? -2 : validityDays));
}
static void Check(bool condition, string description)
{
    if (!condition) throw new InvalidOperationException("FAILED " + description);
    Console.WriteLine("PASS " + description);
}

sealed class ActivationMailbox:IAccountVerificationMailbox
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string,(Guid Id,string Secret)> proofs=new();
    public int Count=>proofs.Count;
    public (Guid Id,string Secret) Read(string email)=>proofs[email];
    public Task DeliverAsync(string recipient,IdentityChallengeKind purpose,Guid challengeId,string secret,DateTimeOffset expiresAt,CancellationToken ct)
    {
        if(!recipient.EndsWith("@example.invalid",StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("Unexpected external recipient.");
        proofs[recipient]=(challengeId,secret);return Task.CompletedTask;
    }
    public Task NotifyPasswordChangedAsync(string recipient,CancellationToken ct)=>Task.CompletedTask;
}

sealed class FixtureOperatorTerminal(bool interactive,params string[] decisions):IOperatorTerminal
{
    private readonly Queue<string> _decisions=new(decisions);
    public bool IsPrivateInteractive=>interactive;
    public List<string> Lines { get; }=[];
    public List<string> Reveals { get; }=[];
    public List<string> Audits { get; }=[];
    public string? ReadLine()=>_decisions.TryDequeue(out var value)?value:null;
    public void Output(string line)=>Lines.Add(line);
    public void Reveal(string line)=>Reveals.Add(line);
    public void Audit(string line)=>Audits.Add(line);
}

