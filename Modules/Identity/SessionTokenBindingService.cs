using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;
using YSuper_BE.Data;

namespace YSuper_BE.Modules.Identity;

public sealed record BoundSession(Guid UserId, Guid SessionId, string ClientId, string? AuthorizationId,
    DateTimeOffset ExpiresAt);

// Internal adapter. Only use principals from a successful credential proof or configured cookie/token
// authentication, never from request payloads. Not registered in the gated cloud host.
public sealed class SessionTokenBindingService(AppDbContext db, TimeProvider time,
    IOpenIddictApplicationManager applications, IOpenIddictAuthorizationManager authorizations,
    IOpenIddictTokenManager tokens, SessionLifecycleService sessions)
{
    public const string SessionClaim = "ys_sid";
    public const string ClientClaim = "ys_client";
    public const string StampClaim = "ys_stamp_hash";

    public async Task<ClaimsPrincipal?> FromCredentialAsync(CredentialSession credential, CancellationToken ct = default)
    {
        var row = await FindActiveAsync(credential.UserId, credential.Session.Id, credential.Session.ClientId, ct);
        if (row is null) return null;
        var identity = new ClaimsIdentity("ysuper-server-credential", Claims.Name, Claims.Role);
        identity.AddClaim(new(Claims.Subject, row.UserId.ToString("D")));
        identity.AddClaim(new(SessionClaim, row.SessionId.ToString("D")));
        identity.AddClaim(new(ClientClaim, row.ClientId));
        identity.AddClaim(new(StampClaim, HashStamp(row.Stamp)));
        return new(identity);
    }

    public async Task<BoundSession?> ValidateAsync(ClaimsPrincipal principal, string? expectedClient,
        bool requireGrant, CancellationToken ct = default)
    {
        var subject = AuthenticatedSubject.Read(principal);
        var sid = ReadSingle(principal, SessionClaim);
        var client = ReadSingle(principal, ClientClaim);
        var stamp = ReadSingle(principal, StampClaim);
        if (subject is null || !Guid.TryParseExact(sid, "D", out var sessionId) || sessionId == Guid.Empty
            || string.IsNullOrEmpty(client) || string.IsNullOrEmpty(stamp)
            || (expectedClient is not null && !string.Equals(client, expectedClient, StringComparison.Ordinal))) return null;
        var row = await FindActiveAsync(subject.Value, sessionId, client, ct);
        if (row is null || !string.Equals(stamp, HashStamp(row.Stamp), StringComparison.Ordinal)) return null;
        if (requireGrant && (string.IsNullOrEmpty(row.AuthorizationId) ||
            !string.Equals(row.AuthorizationId, principal.GetAuthorizationId(), StringComparison.Ordinal))) return null;
        return new(row.UserId, row.SessionId, row.ClientId, row.AuthorizationId, row.ExpiresAt);
    }

    // Same account lock as login/reset. Caller must keep the transaction through grant/token writes.
    public async Task<BoundSession?> LockAndValidateAsync(ClaimsPrincipal principal, string? expectedClient,
        bool requireGrant, CancellationToken ct = default)
    {
        if (db.Database.CurrentTransaction is null) throw new InvalidOperationException("Binding requires a transaction.");
        var subject = AuthenticatedSubject.Read(principal);
        if (subject is null || await IdentityAccountLock.AcquireAsync(db, subject.Value, ct) is null) return null;
        return await ValidateAsync(principal, expectedClient, requireGrant, ct);
    }

    // One grant per credential-created session. No silent second grant/re-consent, and no caller-supplied
    // authorization ID. The OpenIddict handler must already have validated the exact client/redirect/PKCE.
    public async Task<ClaimsPrincipal?> BindNewGrantAsync(ClaimsPrincipal cookiePrincipal, string clientId,
        IEnumerable<string> scopes, CancellationToken ct = default)
    {
        var bound = await LockAndValidateAsync(cookiePrincipal, clientId, false, ct);
        if (bound is null || bound.AuthorizationId is not null) return null;
        var app = await applications.FindByClientIdAsync(clientId, ct);
        if (app is null) return null;
        var appId = await applications.GetIdAsync(app, ct);
        if (appId is null) return null;
        var granted = scopes.Distinct(StringComparer.Ordinal).ToArray();
        var descriptor = new OpenIddictAuthorizationDescriptor
        {
            ApplicationId = appId, Subject = bound.UserId.ToString("D"), Status = Statuses.Valid,
            Type = AuthorizationTypes.Permanent, CreationDate = time.GetUtcNow()
        };
        descriptor.Scopes.UnionWith(granted);
        var authorization = await authorizations.CreateAsync(descriptor, ct);
        var grantId = await authorizations.GetIdAsync(authorization, ct);
        if (string.IsNullOrEmpty(grantId)) throw new InvalidOperationException("Missing grant ID.");
        var version = Guid.NewGuid();
        if (await db.IdentitySessions.Where(s => s.Id == bound.SessionId && s.UserId == bound.UserId &&
            s.ClientId == clientId && s.RevokedAt == null && s.AuthorizationId == null)
            .ExecuteUpdateAsync(set => set.SetProperty(s => s.AuthorizationId, grantId).SetProperty(s => s.Version, version), ct) != 1)
            throw new InvalidOperationException("Session grant bind failed.");
        var identity = new ClaimsIdentity("ysuper-server-grant", Claims.Name, Claims.Role);
        identity.AddClaim(new(Claims.Subject, bound.UserId.ToString("D")));
        foreach (var type in new[] { SessionClaim, ClientClaim, StampClaim })
            identity.AddClaim(new Claim(type, ReadSingle(cookiePrincipal, type)!).SetDestinations(Destinations.AccessToken));
        // Never disclose the stamp in an identity token or user-facing JSON. Only its SHA-256 hash
        // is carried in server-protected claims; access tokens remain encrypted by OpenIddict.
        var principal = new ClaimsPrincipal(identity);
        principal.SetAuthorizationId(grantId);
        principal.SetScopes(granted);
        principal.SetResources(IdentityRuntime.Audience);
        return principal;
    }

    // Called only after bearer authentication, not from an untrusted target user/session identifier.
    // Revoke owned sessions + exact bound grants and token entries atomically with the account lock.
    public async Task<bool> LogoutAsync(ClaimsPrincipal principal, bool all, CancellationToken ct = default)
    {
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var bound = await LockAndValidateAsync(principal, null, true, ct);
        if (bound is null) return false;
        var owned = db.IdentitySessions.AsNoTracking().Where(s => s.UserId == bound.UserId);
        if (!all) owned = owned.Where(s => s.Id == bound.SessionId);
        var ids = await owned.Where(s => s.AuthorizationId != null).Select(s => s.AuthorizationId!)
            .Distinct().ToListAsync(ct);
        foreach (var id in ids)
        {
            var grant = await authorizations.FindByIdAsync(id, ct);
            if (grant is not null)
            {
                if (!string.Equals(await authorizations.GetSubjectAsync(grant, ct), bound.UserId.ToString("D"), StringComparison.Ordinal))
                    throw new InvalidOperationException("Grant ownership mismatch.");
                if (!await authorizations.HasStatusAsync(grant, Statuses.Revoked, ct)
                    && !await authorizations.TryRevokeAsync(grant, ct))
                    throw new InvalidOperationException("Grant revoke conflict.");
            }
            await tokens.RevokeByAuthorizationIdAsync(id, ct);
        }
        if (all) await sessions.RevokeAllAsync(principal, ct);
        else await sessions.RevokeOneAsync(principal, bound.SessionId, ct);
        await tx.CommitAsync(ct);
        return true;
    }

    private sealed record Row(Guid UserId, Guid SessionId, string ClientId, string? AuthorizationId,
        DateTimeOffset ExpiresAt, string Stamp);
    private Task<Row?> FindActiveAsync(Guid user, Guid session, string client, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        return (from s in db.IdentitySessions.AsNoTracking()
                join u in db.Users.AsNoTracking() on s.UserId equals u.Id
                where u.Id == user && s.Id == session && s.ClientId == client &&
                    s.CreatedAt <= now && s.ExpiresAt > now && s.RevokedAt == null &&
                    u.EmailConfirmed && u.DisabledAt == null && !u.TwoFactorEnabled &&
                    u.LockoutEnabled && u.SecurityStamp != null && u.SecurityStamp != ""
                select new Row(u.Id, s.Id, s.ClientId, s.AuthorizationId, s.ExpiresAt, u.SecurityStamp!))
            .SingleOrDefaultAsync(ct);
    }

    private static string? ReadSingle(ClaimsPrincipal principal, string type)
    {
        var values = principal.Identities.Where(i => i.IsAuthenticated).SelectMany(i => i.FindAll(type))
            .Select(c => c.Value).ToArray();
        return values.Length == 1 ? values[0] : null;
    }
    private static string HashStamp(string stamp) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(stamp)));
}
