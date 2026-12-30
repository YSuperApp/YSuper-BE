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
