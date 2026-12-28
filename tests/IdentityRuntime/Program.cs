using System.Net;
using System.Net.Http;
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
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using OpenIddict.Validation;
using YSuper_BE.Data;
using YSuper_BE.Modules.Identity;

if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true")
    throw new InvalidOperationException("Isolated CI fixture only.");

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

Console.WriteLine("PASS secure OIDC discovery configuration; no tokens/accounts/clients issued. PostgreSQL is disposable CI.");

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
WebApplication BuildHost(IdentityRuntime runtime)
{
    var builder = WebApplication.CreateBuilder();
    builder.Logging.ClearProviders(); // never record fixture secret material or protocol bodies
    builder.WebHost.ConfigureKestrel(o =>
    {
        o.Listen(IPAddress.Loopback, 5298, l => l.UseHttps(server));
        o.Listen(IPAddress.Loopback, 5299);
    });
    builder.Services.AddDbContext<AppDbContext>(o => { o.UseNpgsql(pg); o.UseOpenIddict(); });
    builder.Services.AddIdentityFoundation();
    runtime.Register(builder.Services);
    var app = builder.Build();
    runtime.ApplyTransportBoundary(app);
    app.UseAuthentication();
    app.UseAuthorization();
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
    Check(jwksUri.StartsWith(issuer, StringComparison.Ordinal), "same-origin JWKS");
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
