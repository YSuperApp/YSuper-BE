using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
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
