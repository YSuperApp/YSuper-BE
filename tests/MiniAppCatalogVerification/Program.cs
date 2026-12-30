using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using YSuper_BE.Modules.Identity;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using YSuper_BE.Modules.MiniApps;

static void Check(bool condition, string label)
{
    if (!condition) throw new InvalidOperationException(label);
}

var entries = MiniAppCatalog.List();
Check(entries.Count == 1 && entries[0] is { Slug: "ymo", Enabled: false }, "one disabled YMo");
Check(MiniAppCatalog.Find("ymo") == entries[0], "exact slug");
Check(MiniAppCatalog.CheckLaunch("ymo") == MiniAppLaunchDecision.Disabled, "registered but disabled");
foreach (var slug in new string?[] { null, "", "YMO", " ymo", "ymo/", "https://foreign.example.invalid", "../ymo" })
    Check(MiniAppCatalog.CheckLaunch(slug) == MiniAppLaunchDecision.Unknown, "unknown slug denies");
var payload = JsonSerializer.Serialize(entries, new JsonSerializerOptions(JsonSerializerDefaults.Web));
using var json = JsonDocument.Parse(payload);
var fields = json.RootElement[0].EnumerateObject().Select(x => x.Name).Order().ToArray();
Check(fields.SequenceEqual(new[] { "displayName", "enabled", "slug" }), "only public fields");
Console.WriteLine("PASS disabled YMo catalog, exact slug, unknown/disabled launch deny, only public metadata");

var builder = WebApplication.CreateBuilder();
builder.WebHost.UseUrls("http://127.0.0.1:0");
await using var app = builder.Build();
app.MapDisabledMiniAppCatalog();
await app.StartAsync();
using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
{ BaseAddress = new Uri(app.Urls.Single()) };
using (var catalog = await client.GetAsync("/api/mini-apps"))
{
    Check(catalog.StatusCode == HttpStatusCode.OK, "HTTP catalog");
    Check(catalog.Headers.CacheControl?.NoStore == true, "catalog no-store");
    using var document = JsonDocument.Parse(await catalog.Content.ReadAsStringAsync());
    Check(document.RootElement.GetArrayLength() == 1, "single registration");
    var ymo = document.RootElement[0];
    Check(ymo.GetProperty("slug").GetString() == "ymo" && !ymo.GetProperty("enabled").GetBoolean(), "YMo still disabled");
    Check(ymo.EnumerateObject().Select(x => x.Name).Order().SequenceEqual(fields), "HTTP payload contains public metadata only");
}
foreach (var slug in new[] { "ymo", "YMO", "missing", "%20ymo", "ymo%2Fother" })
{
    using var response = await client.PostAsJsonAsync($"/api/mini-apps/{slug}/launch",
        new { redirect = "https://foreign.example.invalid", subject = "synthetic-A" });
    Check(response.StatusCode == HttpStatusCode.NotFound, "disabled or unknown launch denies");
    Check(response.Headers.Location is null, "never redirect untrusted target");
}
await app.StopAsync();
Console.WriteLine("PASS actual loopback HTTP catalog; all launch variants deny; no redirect or sensitive fields");

// Exercise the actual route middleware against ASP.NET's case-insensitive literal routing.
// An anonymous exact enabled endpoint is a 401; unknown/case/slash variants are still 404.
var enabledBuilder = WebApplication.CreateBuilder();
enabledBuilder.WebHost.UseUrls("http://127.0.0.1:0");
await using (var enabledApp = enabledBuilder.Build())
{
    DevMiniAppBridge.UseCanonicalRoutes(enabledApp);
    enabledApp.MapDisabledMiniAppCatalog(true);
    enabledApp.MapPost("/api/mini-apps/ymo/launch", () => Microsoft.AspNetCore.Http.Results.Unauthorized());
    await enabledApp.StartAsync();
    using var enabledClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        { BaseAddress = new Uri(enabledApp.Urls.Single()) };
    using (var exact = await enabledClient.PostAsJsonAsync("/api/mini-apps/ymo/launch", new { probe = true }))
    {
        Check(exact.StatusCode == HttpStatusCode.Unauthorized && exact.Headers.Location is null, "enabled exact guest denied");
    }
    foreach (var path in new[] { "/api/mini-apps/YMO/launch", "/api/mini-apps/missing/launch",
        "/API/mini-apps/ymo/launch", "/api/mini-apps/ymo/LAUNCH", "/api/mini-apps/ymo/launch/" })
    {
        using var response = await enabledClient.PostAsJsonAsync(path, new { probe = true });
        Check(response.StatusCode == HttpStatusCode.NotFound && response.Headers.Location is null, "noncanonical path denied before authentication");
    }
    await enabledApp.StopAsync();
}
Console.WriteLine("PASS canonical enabled launch route: exact guest 401, noncanonical variants 404, no redirect");

// RFC 7636 Appendix B public demonstration vector; no live credentials.
const string verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const string challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
var state = new string('a', 43); var nonce = new string('b', 43);
var now = DateTimeOffset.UnixEpoch.AddDays(1);
var host = new HostSessionSnapshot(DevSsoContract.Issuer, "synthetic-A", "session-A", "Customer", true, now.AddMinutes(10));
var code = new CodeBinding(DevSsoContract.Client, DevSsoContract.Callback, state, nonce, challenge,
    DevSsoContract.Issuer, host.Subject, host.SessionId, DevSsoContract.Scope, now, now.AddSeconds(60));
var lease = new LeaseBinding(DevSsoContract.Client, DevSsoContract.Audience, DevSsoContract.Scope,
    DevSsoContract.Issuer, host.Subject, host.SessionId, now, now.AddMinutes(5));
Check(DevSsoContract.ValidRequest(code.Client, code.Redirect, "S256", challenge, state, nonce), "canonical request");
Check(!DevSsoContract.ValidRequest(code.Client, code.Redirect + "?next=x", "S256", challenge, state, nonce), "exact redirect");
Check(!DevSsoContract.ValidRequest(code.Client, code.Redirect, "plain", challenge, state, nonce), "no plain PKCE");
Check(!DevSsoContract.ValidRequest(code.Client, code.Redirect, "S256", challenge, "short", nonce), "state bounds");
Check(DevSsoContract.ValidProof(verifier, challenge), "S256 proof");
Check(!DevSsoContract.ValidProof(new string('z',43),challenge), "wrong PKCE");
Check(!DevSsoContract.ValidProof(new string('x',129),challenge), "verifier bounds");
Check(!DevSsoContract.ValidProof(new string('é',43),challenge), "ASCII verifier");
bool Exchange(CodeBinding c, HostSessionSnapshot? h, DateTimeOffset t, bool consumed = false, bool service = true,
    string? v = verifier, string? s = null, string? n = null) => DevSsoContract.CanExchange(c,h,DevSsoContract.Client,
        DevSsoContract.Callback,v,s ?? state,n ?? nonce,t,consumed,service);
Check(Exchange(code,host,now), "valid exchange");
Check(!Exchange(code,host,now,consumed:true), "consumed code");
Check(!Exchange(code,host,now,service:false), "unauthenticated service");
Check(!Exchange(code,host,now.AddSeconds(60)), "expired code");
Check(!Exchange(code with { ExpiresAt = now.AddSeconds(61) },host,now), "overlong code");
Check(!Exchange(code,host,now,s:"wrong"), "wrong state");
Check(!Exchange(code,host,now,n:"wrong"), "wrong nonce");
Check(!Exchange(code,host with { Subject = "synthetic-B" },now), "account B denied");
Check(!Exchange(code,host with { SessionId = "other" },now), "other parent session denied");
Check(!Exchange(code,host with { Role = "Admin" },now), "non-customer denied");
Check(!Exchange(code,host with { Active = false },now), "host revoked");
Check(!Exchange(code,null,now), "host unavailable");
Check(!Exchange(code,host with { AbsoluteExpiry = now.AddSeconds(30) },now), "code bounded by parent");
bool Active(LeaseBinding l, HostSessionSnapshot? h, DateTimeOffset t, bool service = true, bool revoked = false)
    => DevSsoContract.CanUseLease(l,h,t,service,revoked);
Check(Active(lease,host,now), "valid lease");
Check(!Active(lease with { Audience = "ysuper-api-dev" },host,now), "wrong audience");
Check(!Active(lease with { Scope = "profile.write" },host,now), "wrong scope");
Check(!Active(lease with { Issuer = "https://foreign.example.invalid/" },host,now), "wrong issuer");
Check(!Active(lease,host,now.AddMinutes(5)), "expiry boundary");
Check(!Active(lease with { ExpiresAt = now.AddMinutes(6) },host,now), "overlong lease");
Check(!Active(lease,host with { Active = false },now), "host revoked invalidates lease");
Check(!Active(lease,host with { Subject = "synthetic-B" },now), "A/B isolation");
Check(!Active(lease,host,now,revoked:true), "local revocation");
Check(!Active(lease,host,now,service:false), "service auth mandatory");
Check(!Active(lease,null,now), "no authority fail closed");
Console.WriteLine("PASS isolated D-012 DEV contract checks (not persistence, not deployed SSO)");

var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?>()).Build();
Check(DevMiniAppBridgeOptions.Load(config,false,null,false) is null,"disabled default without key");
var settings=new IdentityHttpOptions(new Uri(DevSsoContract.Issuer),"ysuper-web-dev",
    new Uri(DevSsoContract.HostOrigin+"/api/auth-callback"),new[]{"synthetic@example.invalid"});
var key=DevSsoGrantRepository.NewOpaque();
var enabled=new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?>{
    ["MiniApps:YMoDev:Enabled"]="true",["MiniApps:YMoDev:ServiceKey"]=key}).Build();
foreach(var edge in new[]{false,true}){
 if(edge){using var bridge=DevMiniAppBridgeOptions.Load(enabled,true,settings,true);Check(bridge is not null,"exact edge permits opt-in");}
 else{bool failed=false;try{using var bridge=DevMiniAppBridgeOptions.Load(enabled,false,settings,true);}catch(InvalidOperationException){failed=true;}Check(failed,"wrong edge denied");}
}
bool missingVault=false;try{using var bridge=DevMiniAppBridgeOptions.Load(enabled,true,settings,false);}catch(InvalidOperationException){missingVault=true;}Check(missingVault,"no vault denied");
Console.WriteLine("PASS D-012 bridge disabled/default, exact DEV opt-in and missing-vault denial");
