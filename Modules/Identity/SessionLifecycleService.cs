using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using YSuper_BE.Data;

namespace YSuper_BE.Modules.Identity;

public sealed record SessionView(Guid Id, string ClientId, string? DeviceLabel,
    DateTimeOffset CreatedAt, DateTimeOffset ExpiresAt, DateTimeOffset? RevokedAt);

// These are server-side session operations, not a replacement for OpenIddict token/grant validation.
// The authorization server must bind session ID to token claims, exact client/grant and perform validation
// on every protected request and refresh. Refresh rotation/reuse handling stays with the provider.
public sealed class SessionLifecycleService(AppDbContext db, TimeProvider time)
{
    public async Task<SessionView?> CreateAsync(ClaimsPrincipal principal, string registeredClientId,
        string? deviceLabel, CancellationToken ct = default)
    {
        var id = AuthenticatedSubject.Read(principal);
        if (id is null || string.IsNullOrWhiteSpace(registeredClientId) || registeredClientId.Length > 100 ||
            registeredClientId.Any(char.IsControl) || deviceLabel?.Length > 80 || deviceLabel?.Any(char.IsControl) == true)
            return null;
        if (!await db.Users.AsNoTracking().AnyAsync(u => u.Id == id && u.EmailConfirmed && u.DisabledAt == null, ct))
            return null;
        var now = time.GetUtcNow();
        var session = new IdentitySession
        {
            UserId = id.Value, ClientId = registeredClientId, DeviceLabel = deviceLabel?.Trim(),
            CreatedAt = now, LastSeenAt = now, ExpiresAt = now.AddDays(IdentitySession.AbsoluteSessionDays)
        };
        db.IdentitySessions.Add(session);
        await db.SaveChangesAsync(ct);
        return new(session.Id, session.ClientId, session.DeviceLabel, session.CreatedAt,
            session.ExpiresAt, session.RevokedAt);
    }

    public Task<bool> IsActiveAsync(ClaimsPrincipal principal, Guid sessionId, string registeredClientId,
        CancellationToken ct = default)
    {
        var id = AuthenticatedSubject.Read(principal);
        return id is null || sessionId == Guid.Empty || string.IsNullOrWhiteSpace(registeredClientId)
            ? Task.FromResult(false)
            : Active(id.Value, sessionId, registeredClientId, time.GetUtcNow()).AnyAsync(ct);
    }

    public async Task<bool> TouchAsync(ClaimsPrincipal principal, Guid sessionId, string registeredClientId,
        CancellationToken ct = default)
    {
        var id = AuthenticatedSubject.Read(principal);
        if (id is null || sessionId == Guid.Empty || string.IsNullOrWhiteSpace(registeredClientId)) return false;
        var now = time.GetUtcNow();
        var version = Guid.NewGuid();
        // No sliding absolute expiry. The auth server may issue a token only if this succeeds.
        return await Active(id.Value, sessionId, registeredClientId, now).Where(s => s.LastSeenAt <= now)
            .ExecuteUpdateAsync(set => set.SetProperty(s => s.LastSeenAt, now).SetProperty(s => s.Version, version), ct) == 1;
    }

    public async Task<int> RevokeOneAsync(ClaimsPrincipal principal, Guid sessionId, CancellationToken ct = default)
    {
        var id = AuthenticatedSubject.Read(principal);
        if (id is null || sessionId == Guid.Empty) return 0;
        return await RevokeAsync(db.IdentitySessions.Where(s => s.UserId == id && s.Id == sessionId), ct);
    }

    public async Task<int> RevokeAllAsync(ClaimsPrincipal principal, CancellationToken ct = default)
    {
        var id = AuthenticatedSubject.Read(principal);
        return id is null ? 0 : await RevokeAsync(db.IdentitySessions.Where(s => s.UserId == id), ct);
    }

    private IQueryable<IdentitySession> Active(Guid userId, Guid sessionId, string clientId, DateTimeOffset now) =>
        db.IdentitySessions.AsNoTracking().Where(s => s.UserId == userId && s.Id == sessionId &&
            s.ClientId == clientId && s.CreatedAt <= now && s.ExpiresAt > now && s.RevokedAt == null &&
            db.Users.Any(u => u.Id == userId && u.EmailConfirmed && u.DisabledAt == null));

    private Task<int> RevokeAsync(IQueryable<IdentitySession> owned, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var version = Guid.NewGuid();
        return owned.Where(s => s.RevokedAt == null)
            .ExecuteUpdateAsync(set => set.SetProperty(s => s.RevokedAt, now).SetProperty(s => s.Version, version), ct);
    }
}
