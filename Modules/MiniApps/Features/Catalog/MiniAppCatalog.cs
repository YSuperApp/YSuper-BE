namespace YSuper_BE.Modules.MiniApps;

public enum MiniAppLaunchDecision { Unknown, Disabled }

/// <summary>Draft Phase 04 foundation. A disabled built-in DEV catalog, not a launch authority.</summary>
public static class MiniAppCatalog
{
    private static readonly IReadOnlyList<MiniAppRegistration> Entries =
        Array.AsReadOnly(new MiniAppRegistration[] { new("ymo", "YMo — Đặt xe", false) });

    public static IReadOnlyList<MiniAppRegistration> List() => Entries;

    public static MiniAppRegistration? Find(string? slug) =>
        Entries.SingleOrDefault(entry => string.Equals(entry.Slug, slug, StringComparison.Ordinal));

    // Until D-012 and G3 are approved and real server validation exists, all launches deny.
    public static MiniAppLaunchDecision CheckLaunch(string? slug) =>
        Find(slug) is null ? MiniAppLaunchDecision.Unknown : MiniAppLaunchDecision.Disabled;
}
