using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using YSuper_BE.Data;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace YSuper_BE.Modules.Identity;

// Internal user authorization only. An admin role must come from the authoritative role store;
// no role is accepted from JSON, cookie claims or token payload. No System authority in user grants.
// A future System policy must use separately registered machine clients/grants and audience.
public sealed class IdentityAccessPolicy(AppDbContext db)
{
    public const string Customer = "Customer";
    public const string Admin = "Admin";
    public const string System = "System";
    public const string ReadProfile = "profile.read";
    public const string WriteProfile = "profile.write";
    public const string ReadAdmin = "admin.read";
    public const string ReadNotifications = "notifications.read";
    public const string WriteNotifications = "notifications.write";

    // Fail closed on unknown/ambiguous memberships, including System on a human account.
    public async Task<string?> RoleAsync(ClaimsPrincipal principal,CancellationToken ct=default)
    {
        var subject=AuthenticatedSubject.Read(principal);
        if(subject is null) return null;
        var roleNames=await (from membership in db.UserRoles.AsNoTracking()
            join role in db.Roles.AsNoTracking() on membership.RoleId equals role.Id
            join user in db.Users.AsNoTracking() on membership.UserId equals user.Id
            where user.Id==subject.Value && user.EmailConfirmed && user.DisabledAt==null && !user.TwoFactorEnabled
            select role.Name).ToListAsync(ct);
        return roleNames.Count==1 && roleNames[0] is Customer or Admin ? roleNames[0] : null;
    }

    public async Task<bool> CanIssueAsync(ClaimsPrincipal principal,IEnumerable<string> scopes,CancellationToken ct=default)
    {
        var role=await RoleAsync(principal,ct);
        if(role is null) return false;
        return scopes.All(s=>s is Scopes.OpenId or Scopes.OfflineAccess ||
            (role==Customer && s is ReadProfile or WriteProfile or ReadNotifications or WriteNotifications) ||
            (role==Admin && s==ReadAdmin));
    }

    // Requires provider bearer authentication, exact audience, token and grant entry validation,
    // and SessionTokenBindingService verification by caller. This is the final scope+DB-role boundary.
    public async Task<bool> AllowsAsync(ClaimsPrincipal principal,string requiredScope,CancellationToken ct=default)
    {
        if(!principal.HasScope(requiredScope)) return false;
        var role=await RoleAsync(principal,ct);
        return (role==Customer && requiredScope is ReadProfile or WriteProfile or ReadNotifications or WriteNotifications) ||
            (role==Admin && requiredScope==ReadAdmin);
    }
}

public enum SecurityEvent
{
    Login, Consent, TokenIssue, ProfileRead, ProfileWrite, AdminRead, Logout, SystemAccess
}
public enum SecurityOutcome
{
    Allowed, Rejected, Throttled, Conflict, Invalid
}

// Low-cardinality operational audit event: no raw user identifier, device/IP, profile, password,
// challenge, token, cookie, authorization code, request path/query or exception. Durable security
// audit and retention/subject pseudonymization remain a separate reviewed policy.
public sealed class IdentitySecurityAudit(ILogger<IdentitySecurityAudit> logger)
{
    public void Record(SecurityEvent kind,SecurityOutcome outcome)
    {
        if(!Enum.IsDefined(kind) || !Enum.IsDefined(outcome)) throw new ArgumentOutOfRangeException();
        logger.LogInformation(new EventId(2100+(int)kind,"IdentitySecurity"),
            "Identity security {SecurityEvent} {Outcome}",kind,outcome);
    }
}
