using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using System.Xml.Linq;
using YSuper_BE.Data;

namespace YSuper_BE.Modules.Identity;

// Discovery remains default when enabled. An independent nested user-flow gate
// requires a registered reviewed mailbox and explicit synthetic test/client settings.
// No automatic provisioning or cloud activation.
public sealed class IdentityRuntime : IDisposable
{
    public const string Audience = "ysuper-api";
    public static readonly TimeSpan AccessLifetime = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan RefreshLifetime = TimeSpan.FromDays(7);
    public Uri Issuer { get; }
    public IReadOnlyList<IPAddress> TrustedProxies { get; }
    public IdentityHttpOptions? UserFlows { get; }
    public WebVaultGatewayOptions? WebVault { get; }
    private readonly X509Certificate2[] signing;
    private readonly X509Certificate2[] encryption;
    private readonly X509Certificate2[] protection;

    private IdentityRuntime(Uri issuer, IPAddress[] proxies, X509Certificate2[] signing,
        X509Certificate2[] encryption, X509Certificate2[] protection, IdentityHttpOptions? userFlows,WebVaultGatewayOptions? webVault)
    {
        Issuer = issuer;
        TrustedProxies = proxies;
        this.signing = signing;
        this.encryption = encryption;
        this.protection = protection;
        UserFlows = userFlows;
        WebVault = webVault;
    }

    public static IdentityRuntime? Load(IConfiguration configuration)
    {
        var section = configuration.GetSection("IdentityServer");
        // Absence/false leaves the existing backend unaffected. Invalid configuration throws.
        if (!section.GetValue<bool>("Enabled"))
        {
            if(section.GetValue<bool>("UserFlows:Enabled")||section.GetValue<bool>("UserFlows:WebVault:Enabled"))
                throw new InvalidOperationException("User flows require enabled identity runtime.");
            return null;
        }
        var issuerText = section["Issuer"];
        if (!Uri.TryCreate(issuerText, UriKind.Absolute, out var issuer) ||
            issuer.Scheme != Uri.UriSchemeHttps || issuer.AbsolutePath != "/" ||
            issuer.UserInfo.Length != 0 || issuer.Query.Length != 0 || issuer.Fragment.Length != 0 ||
            !string.Equals(issuer.AbsoluteUri, issuerText, StringComparison.Ordinal))
            throw new InvalidOperationException("IdentityServer:Issuer must be an exact canonical HTTPS origin with trailing slash.");
        // Never allow the framework's global 'trust any forwarded headers' compatibility switch.
        if (configuration.GetValue<bool>("ASPNETCORE_FORWARDEDHEADERS_ENABLED") ||
            configuration.GetValue<bool>("FORWARDEDHEADERS_ENABLED"))
            throw new InvalidOperationException("Global forwarded-header trust is incompatible with IdentityServer.");
        var proxies = (section.GetSection("TrustedProxyAddresses").Get<string[]>() ?? [])
            .Select(value => IPAddress.TryParse(value, out var ip) &&
                !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any)
                ? ip : throw new InvalidOperationException("IdentityServer trusted proxies must be explicit IP addresses."))
            .Distinct().ToArray();

        var loaded = new List<X509Certificate2>();
        try
        {
            var sign = LoadRole("Signing", X509KeyUsageFlags.DigitalSignature);
            var encrypt = LoadRole("Encryption", X509KeyUsageFlags.KeyEncipherment);
            var protect = LoadRole("DataProtection", X509KeyUsageFlags.KeyEncipherment);
            // Distinct RSA public keys, even if a key has been re-certified with a new thumbprint.
            if (loaded.Select(c => Convert.ToHexString(SHA256.HashData(c.GetPublicKey())))
                .Distinct(StringComparer.Ordinal).Count() != loaded.Count)
                throw new InvalidOperationException("IdentityServer certificate keys must be distinct across roles and versions.");
            var flows=IdentityHttpOptions.Load(configuration,issuer);
            return new(issuer, proxies, sign, encrypt, protect, flows, WebVaultGatewayOptions.Load(configuration,flows));
        }
        catch
        {
            foreach (var certificate in loaded) certificate.Dispose();
            throw;
        }

        X509Certificate2[] LoadRole(string role, X509KeyUsageFlags usage)
        {
            var entries = section.GetSection(role).GetChildren().ToArray();
            if (entries.Length is < 1 or > 3 ||
                !entries.Select(e => e.Key).SequenceEqual(Enumerable.Range(0, entries.Length).Select(i => i.ToString())))
                throw new InvalidOperationException($"IdentityServer:{role} must have one to three contiguous certificate entries starting at 0.");
            var result = new List<X509Certificate2>();
            foreach (var entry in entries)
            {
                var base64 = entry["Pkcs12Base64"];
                var password = entry["Password"];
                if (string.IsNullOrWhiteSpace(base64) || string.IsNullOrWhiteSpace(password))
                    throw new InvalidOperationException($"IdentityServer:{role} certificate material or password is missing.");
                X509Certificate2 certificate;
                byte[]? bytes = null;
                try
                {
                    bytes = Convert.FromBase64String(base64);
                    // Only the in-process private key handle is ephemeral. The PFX is supplied
                    // durably by the environment's secret store and reused after every restart.
                    certificate = X509CertificateLoader.LoadPkcs12(bytes, password, X509KeyStorageFlags.EphemeralKeySet);
                }
                catch (Exception exception) when (exception is CryptographicException or FormatException)
                {
                    // Do not log the original exception, PFX or password.
                    throw new InvalidOperationException($"IdentityServer:{role} certificate could not be loaded.");
                }
                finally
                {
                    if (bytes is not null) CryptographicOperations.ZeroMemory(bytes);
                }
                loaded.Add(certificate);
                using var rsa = certificate.GetRSAPrivateKey();
                var keyUsage = certificate.Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault();
                var now = DateTime.UtcNow;
                if (rsa is null || rsa.KeySize < 2048 ||
                    certificate.NotBefore.ToUniversalTime() > now ||
                    // DP historical certificates may be expired: they decrypt old key-ring records.
                    ((role != "DataProtection" || result.Count == 0) && certificate.NotAfter.ToUniversalTime() <= now) ||
                    keyUsage is null || !keyUsage.KeyUsages.HasFlag(usage) ||
                    certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority))
                    throw new InvalidOperationException($"IdentityServer:{role} certificate has invalid key, validity, or usage.");
                result.Add(certificate);
            }
            return result.ToArray();
        }
    }

    public void Register(IServiceCollection services,bool notificationsEnabled=false)
    {
        if(UserFlows is not null) IdentityHttpHost.Register(services,UserFlows);
        services.AddAuthentication();
        services.AddAuthorization();
        services.AddDataProtection()
            .SetApplicationName("YSuper.Identity:" + Issuer.AbsoluteUri)
            .PersistKeysToDbContext<AppDbContext>()
            .ProtectKeysWithCertificate(protection[0])
            .UnprotectKeysWithAnyCertificate(protection);
        services.AddHealthChecks().AddCheck<IdentityKeyRingHealthCheck>("identity-key-ring", tags: ["ready"], timeout: TimeSpan.FromSeconds(10));
        services.AddOpenIddict()
            .AddServer(options =>
            {
                options.SetIssuer(Issuer)
                    .SetAuthorizationEndpointUris("connect/authorize")
                    .SetTokenEndpointUris("connect/token")
                    .AllowAuthorizationCodeFlow()
                    .AllowRefreshTokenFlow()
                    .RequireProofKeyForCodeExchange()
                    .SetAccessTokenLifetime(AccessLifetime)
                    .SetIdentityTokenLifetime(AccessLifetime)
                    .SetAuthorizationCodeLifetime(TimeSpan.FromMinutes(2))
                    .SetRefreshTokenLifetime(RefreshLifetime)
                    .DisableSlidingRefreshTokenExpiration()
                    .SetRefreshTokenReuseLeeway(TimeSpan.Zero)
                    .RegisterScopes("profile.read", "profile.write", "admin.read");
                if(notificationsEnabled)options.RegisterScopes(IdentityAccessPolicy.ReadNotifications,IdentityAccessPolicy.WriteNotifications);
                foreach (var cert in signing) options.AddSigningCertificate(cert);
                foreach (var cert in encryption) options.AddEncryptionCertificate(cert);
                // Keep OpenIddict transport security, token storage and rolling refresh enabled.
                // No passthrough or sign-in handlers unless the independent user-flow gate is enabled.
                if(UserFlows is null) options.UseAspNetCore();
                else options.UseAspNetCore().EnableAuthorizationEndpointPassthrough().EnableTokenEndpointPassthrough();
            })
            .AddValidation(options =>
            {
                options.UseLocalServer();
                options.UseAspNetCore();
                options.AddAudiences(Audience);
                options.EnableTokenEntryValidation();
                options.EnableAuthorizationEntryValidation();
            });
    }

    public void ApplyTransportBoundary(WebApplication app)
    {
        if (TrustedProxies.Count > 0)
        {
            var options = new ForwardedHeadersOptions
            {
                // Only scheme is used. Never accept forwarded host/client identity here.
                ForwardedHeaders = ForwardedHeaders.XForwardedProto,
                ForwardLimit = 1
            };
            options.KnownIPNetworks.Clear();
            options.KnownProxies.Clear();
            foreach (var address in TrustedProxies) options.KnownProxies.Add(address);
            app.UseForwardedHeaders(options);
        }

        app.Use(async (context, next) =>
        {
            // Gate the exact runtime prefix, before OpenIddict's authentication handler.
            if (UserFlows is null && IdentityHttpHost.IsFlowPath(context.Request.Path))
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                context.Response.Headers.CacheControl = "no-store";
                return;
            }

            if (IdentityHttpHost.IsFlowPath(context.Request.Path) ||
                context.Request.Path.StartsWithSegments("/.well-known", StringComparison.OrdinalIgnoreCase))
            {
                IdentityHttpHost.Boundary(context);
                var host = context.Request.Host;
                if (!context.Request.IsHttps || !string.Equals(host.Host, Issuer.IdnHost, StringComparison.OrdinalIgnoreCase) ||
                    (host.Port ?? 443) != Issuer.Port)
                {
                    context.Response.StatusCode = StatusCodes.Status400BadRequest;
                    context.Response.Headers.CacheControl = "no-store";
                    return;
                }
            }
            try { await next(context); }
            catch (AccountMailboxUnavailableException) when (!context.Response.HasStarted)
            {
                context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                context.Response.Headers.CacheControl = "no-store";
            }
        });
    }

    public void MapUserFlows(WebApplication app)
    {
        if(UserFlows is not null) IdentityHttpHost.Map(app,UserFlows);
        if(WebVault is not null) WebVaultGateway.Map(app,WebVault);
    }

    public void Dispose()
    {
        WebVault?.Dispose();
        foreach (var certificate in signing.Concat(encryption).Concat(protection)) certificate.Dispose();
    }
}

// Registered only for the enabled runtime. A missing database grant or failed durable
// persistence must not look ready. Avoid exposing key material or exception details.
public sealed class IdentityKeyRingHealthCheck(AppDbContext db, IDataProtectionProvider provider) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        try
        {
            var before = await db.DataProtectionKeys.AsNoTracking().Select(k => k.Xml).ToListAsync(cancellationToken);
            if (before.Any(xml => !Encrypted(xml))) return HealthCheckResult.Unhealthy("Invalid protected key ring.");
            var protector = provider.CreateProtector("YSuper.Identity.HealthProbe.v1");
            var challenge = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
            if (protector.Unprotect(protector.Protect(challenge)) != challenge)
                return HealthCheckResult.Unhealthy("Key ring roundtrip failed.");
            var after = await db.DataProtectionKeys.AsNoTracking().Select(k => k.Xml).ToListAsync(cancellationToken);
            return after.Count > 0 && after.All(Encrypted)
                ? HealthCheckResult.Healthy()
                : HealthCheckResult.Unhealthy("Durable encrypted key ring unavailable.");
        }
        catch
        {
            return HealthCheckResult.Unhealthy("Identity key ring unavailable.");
        }
    }

    private static bool Encrypted(string? xml)
    {
        if (string.IsNullOrWhiteSpace(xml)) return false;
        var document = XElement.Parse(xml);
        return document.Descendants().Any(e => e.Name.LocalName == "encryptedSecret") &&
            !document.Descendants().Any(e => e.Name.LocalName == "masterKey");
    }
}
