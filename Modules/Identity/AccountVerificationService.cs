using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using YSuper_BE.Data;
using YSuper_BE.Modules.Users;

namespace YSuper_BE.Modules.Identity;

// Internal only. No host DI registration or HTTP route until the mailbox and public abuse controls are reviewed.
public interface IAccountVerificationMailbox
{
    Task DeliverAsync(string recipient, Guid challengeId, string secret, DateTimeOffset expiresAt,
        CancellationToken cancellationToken);
}

public enum RegistrationStatus { Accepted, Invalid }

// Instantiate in one request scope only. Do not log passwords, mailbox payloads, or challenge secrets.
public sealed class AccountVerificationService(
    AppDbContext db, UserManager<ApplicationUser> users, TimeProvider clock, IAccountVerificationMailbox mailbox)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);
    public const int MaxAttempts = 5;

    public async Task<RegistrationStatus> RegisterAsync(string? email, string? password, string? displayName,
        CancellationToken ct = default)
    {
        email = email?.Trim();
        displayName = displayName?.Trim();
        if (string.IsNullOrEmpty(email) || email.Length > 254 || !new EmailAddressAttribute().IsValid(email)
            || string.IsNullOrEmpty(password) || password.Length > 256
            || string.IsNullOrEmpty(displayName) || displayName.Length > 80)
            return RegistrationStatus.Invalid;

        var now = clock.GetUtcNow();
        var account = new ApplicationUser
        {
            Id = Guid.NewGuid(), Email = email, UserName = email, EmailConfirmed = false,
            CreatedAt = now, UpdatedAt = now,
            Profile = new UserProfile { DisplayName = displayName, CreatedAt = now, UpdatedAt = now }
        };
        // Apply Identity's password policy before the duplicate lookup.
        foreach (var validator in users.PasswordValidators)
            if (!(await validator.ValidateAsync(users, account, password)).Succeeded)
                return RegistrationStatus.Invalid;

        // A duplicate never changes the account/password or issues a fresh challenge.
        if (await users.FindByEmailAsync(email) is not null) return RegistrationStatus.Accepted;
        var secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var challenge = new IdentityChallenge
        {
            UserId = account.Id, Kind = IdentityChallengeKind.VerifyEmail,
            CreatedAt = now, ExpiresAt = now + Lifetime, MaxAttempts = MaxAttempts
        };
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            try
            {
                var result = await users.CreateAsync(account, password);
                if (!result.Succeeded)
                    return result.Errors.Any(e => e.Code is "DuplicateEmail" or "DuplicateUserName")
                        ? RegistrationStatus.Accepted : RegistrationStatus.Invalid;
                challenge.Digest = Digest(challenge, account, secret);
                db.IdentityChallenges.Add(challenge);
                await db.SaveChangesAsync(ct);
                await tx.CommitAsync(ct);
            }
            catch (DbUpdateException ex) when (ex.InnerException is PostgresException
                { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: "EmailIndex" or "UserNameIndex" })
            {
                await tx.RollbackAsync(ct);
                db.ChangeTracker.Clear();
                return RegistrationStatus.Accepted;
            }
        }
        // Only after commit. Delivery is not durable or retried here; resend/outbox is a future gate.
        await mailbox.DeliverAsync(email, challenge.Id, secret, challenge.ExpiresAt, ct);
        return RegistrationStatus.Accepted;
    }

    // A valid mailbox secret AND knowledge of the registration password are required.
    // This prevents confirming an account pre-registered with someone else's email and password.
    public async Task<bool> VerifyAsync(Guid challengeId, string? secret, string? password, CancellationToken ct = default)
    {
        if (challengeId == Guid.Empty || string.IsNullOrEmpty(password) || password.Length > 256) return false;
        var now = clock.GetUtcNow();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var challenge = await db.IdentityChallenges.AsNoTracking()
            .SingleOrDefaultAsync(x => x.Id == challengeId && x.Kind == IdentityChallengeKind.VerifyEmail
                && x.ConsumedAt == null && x.ExpiresAt > now && x.Attempts < x.MaxAttempts, ct);
        if (challenge is null) return false;
        var user = await users.FindByIdAsync(challenge.UserId.ToString("D"));
        if (user is null || user.DisabledAt != null || user.EmailConfirmed) return false;

        var match = secret?.Length == 64 && CryptographicOperations.FixedTimeEquals(
            Convert.FromHexString(challenge.Digest), Convert.FromHexString(Digest(challenge, user, secret)));
        var valid = match && await users.CheckPasswordAsync(user, password);
        var commitTime = clock.GetUtcNow();
        var eligible = db.IdentityChallenges.Where(x => x.Id == challenge.Id
            && x.Kind == IdentityChallengeKind.VerifyEmail && x.ConsumedAt == null
            && x.ExpiresAt > commitTime && x.Attempts < x.MaxAttempts);
        var nextVersion = Guid.NewGuid();
        var changed = valid
            ? await eligible.Where(x => x.Version == challenge.Version).ExecuteUpdateAsync(s => s.SetProperty(x => x.ConsumedAt, (DateTimeOffset?)commitTime)
                .SetProperty(x => x.Version, nextVersion), ct)
            : await eligible.ExecuteUpdateAsync(s => s.SetProperty(x => x.Attempts, x => x.Attempts + 1)
                .SetProperty(x => x.Version, nextVersion), ct);
        if (changed != 1) return false;
        if (valid)
        {
            user.EmailConfirmed = true;
            user.UpdatedAt = commitTime;
            // Identity's optimistic concurrency stamp protects against simultaneous user changes.
            if (!(await users.UpdateAsync(user)).Succeeded) return false;
        }
        await tx.CommitAsync(ct);
        return valid;
    }

    // Purpose, recipient identity, and security stamp binding invalidates altered account or purpose.
    private static string Digest(IdentityChallenge challenge, ApplicationUser user, string secret)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            $"ysuper:email:v1|{challenge.Id:D}|{challenge.UserId:D}|{(int)challenge.Kind}|{user.NormalizedEmail}|{user.SecurityStamp}|{secret}")));
}
