using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using YSuper_BE.Data;
using YSuper_BE.Modules.Identity;

namespace YSuper_BE.Modules.Users;

public sealed record ProfileView(string DisplayName, Guid Version);
public enum ProfileWriteStatus { Updated, Unauthenticated, Invalid, NotFoundOrConflict }
public sealed record ProfileWriteResult(ProfileWriteStatus Status, ProfileView? Profile = null);

// Not an HTTP endpoint. Caller must enforce validated YSuper audience/scope and no-store responses.
public sealed class ProfileService(AppDbContext db, TimeProvider time)
{
    public async Task<ProfileView?> GetAsync(ClaimsPrincipal principal, CancellationToken ct = default)
    {
        var id = AuthenticatedSubject.Read(principal);
        if (id is null) return null;
        return await ActiveProfiles(id.Value).Select(p => new ProfileView(p.DisplayName, p.Version))
            .SingleOrDefaultAsync(ct);
    }

    public async Task<ProfileWriteResult> UpdateDisplayNameAsync(ClaimsPrincipal principal,
        string? displayName, Guid expectedVersion, CancellationToken ct = default)
    {
        var id = AuthenticatedSubject.Read(principal);
        if (id is null) return new(ProfileWriteStatus.Unauthenticated);
        var name = displayName?.Trim();
        if (string.IsNullOrWhiteSpace(name) || name.Length > 80 || name.Any(char.IsControl) ||
            expectedVersion == Guid.Empty)
            return new(ProfileWriteStatus.Invalid);
        var version = Guid.NewGuid();
        var updatedAt = time.GetUtcNow();
        var rows = await ActiveProfiles(id.Value).Where(p => p.Version == expectedVersion)
            .ExecuteUpdateAsync(set => set
                .SetProperty(p => p.DisplayName, name)
                .SetProperty(p => p.UpdatedAt, updatedAt)
                .SetProperty(p => p.Version, version), ct);
        return rows == 1 ? new(ProfileWriteStatus.Updated, new(name, version)) :
            new(ProfileWriteStatus.NotFoundOrConflict);
    }

    private IQueryable<UserProfile> ActiveProfiles(Guid subject) =>
        db.UserProfiles.AsNoTracking().Where(p => p.UserId == subject &&
            db.Users.Any(u => u.Id == subject && u.EmailConfirmed && u.DisabledAt == null));
}
