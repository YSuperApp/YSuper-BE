using System.Text.Json;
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
