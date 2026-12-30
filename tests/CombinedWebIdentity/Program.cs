using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;
using YSuper_BE.Data;
using YSuper_BE.Modules.Identity;
using YSuper_BE.Modules.Users;

// A separate, disposable GitHub Actions PostgreSQL DB; never read application
// configuration, a database URL, deployment credentials or external endpoints.
if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
    Environment.GetEnvironmentVariable("YSUPER_COMBINED_FIXTURE") != "isolated")
    throw new InvalidOperationException("Combined CI fixture only.");
const string issuer = "https://ysuper-be-dev.onrender.com/";
const string callback = "https://ysuper-fe-dev.vercel.app/api/auth-callback";
const string clientId = "ysuper-web-dev";
const string db = "Host=127.0.0.1;Port=5432;Database=ysuper_combined_ci;Username=ysuper_ci;Password=fixture_only_password";
const string runtimeDb = "Host=127.0.0.1;Port=5432;Database=ysuper_combined_ci;Username=ysuper_runtime;Password=runtime_fixture_only_password";
const string emailA = "combined-a@example.invalid", emailB = "combined-b@example.invalid";
var pwA = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)) + "Aa1!";
var pwB = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)) + "Bb2!";
var pfxPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
using var sign = Purpose("combined signing", X509KeyUsageFlags.DigitalSignature);
using var enc = Purpose("combined encryption", X509KeyUsageFlags.KeyEncipherment);
using var dp = Purpose("combined data protection", X509KeyUsageFlags.KeyEncipherment);
using var caKey = RSA.Create(2048);
var caRequest = new CertificateRequest("CN=Combined fixture CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,true));
caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey,false));
using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-2),DateTimeOffset.UtcNow.AddDays(2));
using var tlsKey = RSA.Create(2048);
var tlsRequest = new CertificateRequest("CN=ysuper-be-dev.onrender.com",tlsKey,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
var san = new SubjectAlternativeNameBuilder();
san.AddDnsName("ysuper-be-dev.onrender.com");
tlsRequest.CertificateExtensions.Add(san.Build());
tlsRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
tlsRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature|X509KeyUsageFlags.KeyEncipherment,true));
tlsRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection {new Oid("1.3.6.1.5.5.7.3.1")},false));
using var tlsPublic = tlsRequest.Create(ca,DateTimeOffset.UtcNow.AddHours(-1),DateTimeOffset.UtcNow.AddDays(1),RandomNumberGenerator.GetBytes(16));
using var tls = tlsPublic.CopyWithPrivateKey(tlsKey);
var serviceKey = Microsoft.AspNetCore.WebUtilities.WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
var encryptionKey = Microsoft.AspNetCore.WebUtilities.WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
var config = new Dictionary<string,string?>
{
    ["IdentityServer:Enabled"]="true", ["IdentityServer:Issuer"]=issuer,
    ["IdentityServer:UserFlows:Enabled"]="true", ["IdentityServer:UserFlows:ClientId"]=clientId,
    ["IdentityServer:UserFlows:RedirectUri"]=callback,
    ["IdentityServer:UserFlows:WebVault:Enabled"]="true",
    ["IdentityServer:UserFlows:WebVault:ServiceKey"]=serviceKey,
    ["IdentityServer:UserFlows:WebVault:EncryptionKey"]=encryptionKey,
    ["IdentityServer:UserFlows:TestEmails:0"]=emailA, ["IdentityServer:UserFlows:TestEmails:1"]=emailB
};
Put("Signing",sign); Put("Encryption",enc); Put("DataProtection",dp);
using var runtime = IdentityRuntime.Load(new ConfigurationBuilder().AddInMemoryCollection(config).Build())!;
await using (var seed = Build(db))
{
    await using var scope = seed.Services.CreateAsyncScope();
    var ctx = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    var current = await ctx.Database.SqlQueryRaw<string>("SELECT current_database()::text AS \"Value\"").SingleAsync();
    Check(current=="ysuper_combined_ci" && !await ctx.Users.AnyAsync(),"fixture DB empty");
    var roles=scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole<Guid>>>();
    var users=scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
    Check((await roles.CreateAsync(new IdentityRole<Guid>{Id=Guid.NewGuid(),Name=IdentityAccessPolicy.Customer})).Succeeded,"fixture role");
    await Seed(emailA,pwA,"Combined A"); await Seed(emailB,pwB,"Combined B");
    var clients=scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
    await clients.CreateAsync(new OpenIddictApplicationDescriptor
    {
        ClientId=clientId,ClientType=ClientTypes.Public,ConsentType=ConsentTypes.Explicit,
        RedirectUris={new Uri(callback)},
        Permissions={Permissions.Endpoints.Authorization,Permissions.Endpoints.Token,Permissions.GrantTypes.AuthorizationCode,
            Permissions.GrantTypes.RefreshToken,Permissions.ResponseTypes.Code,Permissions.Prefixes.Scope+IdentityAccessPolicy.ReadProfile,Permissions.Prefixes.Scope+IdentityAccessPolicy.WriteProfile},
        Requirements={Requirements.Features.ProofKeyForCodeExchange}
    });
    async Task Seed(string email,string password,string display)
    {
        var user = new ApplicationUser{Id=Guid.NewGuid(),Email=email,UserName=email,EmailConfirmed=true,
            Profile=new UserProfile{DisplayName=display}};
        Check((await users.CreateAsync(user,password)).Succeeded,"fixture account");
        Check((await users.AddToRoleAsync(user,IdentityAccessPolicy.Customer)).Succeeded,"fixture customer membership");
    }
}

var temp=Directory.CreateTempSubdirectory("ysuper-combined-");
var caPath=Path.Combine(temp.FullName,"ca.pem");
await File.WriteAllTextAsync(caPath,ca.ExportCertificatePem());
await using var app=Build(runtimeDb);
try
{
    await app.StartAsync();
    await using (var scope=app.Services.CreateAsyncScope())
    {
        var ctx=scope.ServiceProvider.GetRequiredService<AppDbContext>();
        Check(await ctx.Database.SqlQueryRaw<string>("SELECT current_user::text AS \"Value\"").SingleAsync()=="ysuper_runtime","restricted runtime");
    }
    var start = new ProcessStartInfo("node"){UseShellExecute=false,WorkingDirectory=Directory.GetCurrentDirectory()};
    start.ArgumentList.Add("tests/CombinedWebIdentity/combined.mjs");
    // The test child receives only local fixture configuration, not Actions tokens,
    // proxy or cloud credentials; stdout is stage names only.
    start.Environment.Clear();
    start.Environment["PATH"]=Environment.GetEnvironmentVariable("PATH")!;
    start.Environment["GITHUB_ACTIONS"]="true";
    start.Environment["YSUPER_COMBINED_FIXTURE"]="isolated";
    start.Environment["FIXTURE_CA"]=caPath;
    start.Environment["FIXTURE_SERVICE_KEY"]=serviceKey;
    start.Environment["FIXTURE_FE_DIR"]=Environment.GetEnvironmentVariable("FIXTURE_FE_DIR")??throw new InvalidOperationException("Pinned FE checkout required.");
    start.Environment["FIXTURE_PASSWORD_A"]=pwA;
    start.Environment["FIXTURE_PASSWORD_B"]=pwB;
    using var node=Process.Start(start)??throw new InvalidOperationException("Unable to start combined fixture.");
    using var timeout=new CancellationTokenSource(TimeSpan.FromMinutes(3));
    try { await node.WaitForExitAsync(timeout.Token); }
    catch(OperationCanceledException) { if(!node.HasExited)node.Kill(entireProcessTree:true); throw new InvalidOperationException("Combined fixture timed out."); }
    Check(node.ExitCode==0,"actual combined browser flow");
}
finally
{
    await app.StopAsync();
    temp.Delete(recursive:true);
    NpgsqlConnection.ClearAllPools();
}

Console.WriteLine("PASS combined actual HTTPS OpenIddict plus pinned Web BFF on disposable PostgreSQL");
WebApplication Build(string connection)
{
    var builder=WebApplication.CreateBuilder();
    builder.Logging.ClearProviders();
    builder.WebHost.ConfigureKestrel(o=>o.Listen(IPAddress.Loopback,5297,l=>l.UseHttps(tls)));
    builder.Services.AddDbContext<AppDbContext>(o=>{o.UseNpgsql(connection);o.UseOpenIddict();});
    builder.Services.AddIdentityFoundation();
    builder.Services.AddCors(o=>o.AddPolicy("Frontend",policy=>policy.WithOrigins("https://ysuper-fe-dev.vercel.app").AllowAnyHeader().AllowAnyMethod()));
    builder.Services.AddSingleton<IAccountVerificationMailbox,NoExternalMailbox>();
    runtime.Register(builder.Services);
    var host=builder.Build();
    runtime.ApplyTransportBoundary(host);
    host.UseCors("Frontend");
    host.UseAuthentication();host.UseAuthorization();runtime.MapUserFlows(host);
    return host;
}
void Put(string role,X509Certificate2 cert)
{
    config[$"IdentityServer:{role}:0:Pkcs12Base64"]=Convert.ToBase64String(cert.Export(X509ContentType.Pfx,pfxPassword));
    config[$"IdentityServer:{role}:0:Password"]=pfxPassword;
}
static X509Certificate2 Purpose(string name,X509KeyUsageFlags usage)
{
    using var key=RSA.Create(2048);
    var req=new CertificateRequest("CN="+name,key,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
    req.CertificateExtensions.Add(new X509KeyUsageExtension(usage,true));
    req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey,false));
    return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),DateTimeOffset.UtcNow.AddDays(90));
}
static void Check(bool ok,string stage)
{
    if(!ok)throw new InvalidOperationException("Fixture check failed: "+stage);
}
sealed class NoExternalMailbox:IAccountVerificationMailbox
{
    public Task DeliverAsync(string recipient,IdentityChallengeKind purpose,Guid challengeId,string secret,DateTimeOffset expiresAt,CancellationToken ct)
        => throw new InvalidOperationException("No delivery in combined fixture.");
    public Task NotifyPasswordChangedAsync(string recipient,CancellationToken ct)
        => throw new InvalidOperationException("No delivery in combined fixture.");
}
