using System.Security.Claims;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace YSuper_BE.Modules.Identity;

// Only call after the server's configured token/cookie authentication and authorization succeeded.
// Never construct the principal from request JSON/headers. Reject ambiguous/malformed subjects.
public static class AuthenticatedSubject
{
    public static Guid? Read(ClaimsPrincipal principal)
    {
        if (!principal.Identities.Any(identity => identity.IsAuthenticated)) return null;
        var subjects = principal.Identities.Where(identity => identity.IsAuthenticated)
            .SelectMany(identity => identity.FindAll(Claims.Subject)).Select(x => x.Value).Distinct(StringComparer.Ordinal).ToArray();
        return subjects.Length == 1 && Guid.TryParseExact(subjects[0], "D", out var id) && id != Guid.Empty
            ? id : null;
    }
}
