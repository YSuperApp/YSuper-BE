using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using YSuper_BE.Data;

namespace YSuper_BE.Modules.Identity;

// Uses the same configured default Identity password hasher for non-eligible accounts.
// This is bounded hash work, not a guarantee of equal network timing. Public throttling remains mandatory.
public sealed class CredentialDummyHash
{
    private readonly ApplicationUser dummy = new() { Id = Guid.NewGuid() };
    private readonly PasswordHasher<ApplicationUser> hasher;
    private readonly string hash;
    public CredentialDummyHash(IOptions<PasswordHasherOptions> options)
    {
        hasher = new PasswordHasher<ApplicationUser>(options);
        hash = hasher.HashPassword(dummy, Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
    }
    internal void Verify(string supplied) => _ = hasher.VerifyHashedPassword(dummy, hash, supplied);
}

public sealed record CredentialSession(Guid UserId, SessionView Session);

// Internal orchestration only. No public HTTP route or cloud DI registration until the
// private mailbox, proxy, client/redirect/scope policy and abuse controls are reviewed.
public sealed class CredentialLoginService(
    AppDbContext db, UserManager<ApplicationUser> users, IOpenIddictApplicationManager applications,
    SessionLifecycleService sessions, CredentialDummyHash dummy)
{
    // registeredClientId is selected/validated by the server's client flow, never trusted from JSON.
    // All bad credentials/states map to the same null; never send detailed Identity errors.
    public async Task<CredentialSession?> LoginAsync(string? email, string? password, string registeredClientId,
        string? deviceLabel, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(password) || password.Length > 256 ||
            !SessionLifecycleService.ValidClientAndDevice(registeredClientId, deviceLabel)) return null;
        email = email?.Trim();
        if (string.IsNullOrEmpty(email) || email.Length > 254 || !new EmailAddressAttribute().IsValid(email))
        {
            dummy.Verify(password);
            return null;
        }
        if (await applications.FindByClientIdAsync(registeredClientId, ct) is null) return null;
        var normalized = users.NormalizeEmail(email);
        var id = await db.Users.AsNoTracking().Where(u => u.NormalizedEmail == normalized)
            .Select(u => (Guid?)u.Id).SingleOrDefaultAsync(ct);
        if (id is null)
        {
            dummy.Verify(password);
            return null;
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var user = await IdentityAccountLock.AcquireAsync(db, id.Value, ct);
        // MFA is not yet implemented; never bypass enabled MFA. Require lockout support.
        if (user is null || user.NormalizedEmail != normalized || !user.EmailConfirmed || user.DisabledAt != null ||
            user.TwoFactorEnabled || !user.LockoutEnabled || string.IsNullOrEmpty(user.PasswordHash) ||
            string.IsNullOrEmpty(user.SecurityStamp) || await users.IsLockedOutAsync(user))
        {
            dummy.Verify(password);
            return null;
        }
        if (!await users.CheckPasswordAsync(user, password))
        {
            if (!(await users.AccessFailedAsync(user)).Succeeded) return null;
            await tx.CommitAsync(ct);
            return null;
        }
        if (!(await users.ResetAccessFailedCountAsync(user)).Succeeded) return null;
        // Session is inserted before releasing the same lock used by recovery. If reset wins
        // first, the old password fails; if login wins first, reset revokes its session.
        var session = await sessions.CreateLockedAsync(user, registeredClientId, deviceLabel, ct);
        if (session is null) return null;
        await tx.CommitAsync(ct);
        return new(user.Id, session);
    }
}
