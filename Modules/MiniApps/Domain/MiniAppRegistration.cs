namespace YSuper_BE.Modules.MiniApps;

// Public metadata only. The eventual confidential registration/redirect configuration belongs
// to the server-side launch flow, not the catalog DTO.
public sealed record MiniAppRegistration(string Slug, string DisplayName, bool Enabled);
