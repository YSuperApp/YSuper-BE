using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using OpenIddict.Abstractions;
using YSuper_BE.Data;
using YSuper_BE.Modules.Users;

namespace YSuper_BE.Modules.Identity;

// Internal only. No host DI registration or HTTP route until the mailbox and public abuse controls are reviewed.
public interface IAccountVerificationMailbox
{
    Task DeliverAsync(string recipient, IdentityChallengeKind purpose, Guid challengeId, string secret,
        DateTimeOffset expiresAt, CancellationToken cancellationToken);
    Task NotifyPasswordChangedAsync(string recipient, CancellationToken cancellationToken);
}

// Adapters must map transport failures to this exception without exposing message contents.
public sealed class AccountMailboxUnavailableException() : Exception("Account mailbox unavailable.") { }

public enum RegistrationStatus { Accepted, Invalid }

// Instantiate in one request scope only. Do not log passwords, mailbox payloads, or challenge secrets.
public sealed class AccountVerificationService(
    AppDbContext db, UserManager<ApplicationUser> users, TimeProvider clock, IAccountVerificationMailbox mailbox,
    IOpenIddictAuthorizationManager authorizations, IOpenIddictTokenManager tokens,
    ILogger<AccountVerificationService> logger)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);
    public static readonly TimeSpan RecoveryLifetime = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan DeliveryCooldown = TimeSpan.FromMinutes(2);
    public const int MaxAttempts = 5;
    public const int MaxDeliveriesPerDay = 5;

    public Task<RegistrationStatus> RegisterAsync(string? email, string? password, string? displayName,
        CancellationToken ct = default) => RegisterCoreAsync(email,password,displayName,false,ct);
    // Only the HTTP adapter uses this fixed role; callers cannot nominate any role.
    public Task<RegistrationStatus> RegisterCustomerAsync(string? email,string? password,string? displayName,
        CancellationToken ct = default) => RegisterCoreAsync(email,password,displayName,true,ct);

    private async Task<RegistrationStatus> RegisterCoreAsync(string? email,string? password,string? displayName,
        bool assignCustomer,CancellationToken ct)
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
                if (assignCustomer)
                {
                    // The role must already be provisioned by the operator; never seed it from HTTP.
                    if (!await db.Roles.AsNoTracking().AnyAsync(r=>r.Name==IdentityAccessPolicy.Customer,ct) ||
                        !(await users.AddToRoleAsync(account,IdentityAccessPolicy.Customer)).Succeeded)
                        throw new InvalidOperationException("Customer role is not provisioned.");
                }
                challenge.Digest = Digest(challenge, account, secret);
                db.IdentityChallenges.Add(challenge);
                await db.SaveChangesAsync(ct);
                if (mailbox is ITransactionalAccountMailbox)
                    await mailbox.DeliverAsync(email, challenge.Kind, challenge.Id, secret, challenge.ExpiresAt, ct);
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
        // Compatibility for isolated in-memory fixtures only; durable adapters enqueue inside the transaction.
        if (mailbox is not ITransactionalAccountMailbox) await DeliverAsync(email, challenge, secret, ct);
        return RegistrationStatus.Accepted;
    }

    // Return the same accepted result whether the address exists, is eligible, or is throttled.
    // Public HTTP timing equivalence, per-IP limits and anti-abuse controls remain a separate release gate.
    public Task<RegistrationStatus> ResendVerificationAsync(string? email, CancellationToken ct = default)
        => IssueReplacementAsync(email, IdentityChallengeKind.VerifyEmail, ct);

    public Task<RegistrationStatus> RequestRecoveryAsync(string? email, CancellationToken ct = default)
        => IssueReplacementAsync(email, IdentityChallengeKind.RecoverPassword, ct);

    private async Task<RegistrationStatus> IssueReplacementAsync(string? email, IdentityChallengeKind purpose, CancellationToken ct)
    {
        email = email?.Trim();
        if (string.IsNullOrEmpty(email) || email.Length > 254 || !new EmailAddressAttribute().IsValid(email))
            return RegistrationStatus.Accepted;
        var normalized = users.NormalizeEmail(email);
        if (string.IsNullOrEmpty(normalized)) return RegistrationStatus.Accepted;
        var id = await db.Users.AsNoTracking().Where(x => x.NormalizedEmail == normalized)
            .Select(x => (Guid?)x.Id).SingleOrDefaultAsync(ct);
        if (id is null) return RegistrationStatus.Accepted;

        IdentityChallenge challenge;
        string secret;
        string recipient;
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            // All issue/consume operations for an account take this row lock first, even across workers.
            var user = await IdentityAccountLock.AcquireAsync(db, id.Value, ct);
            if (user is null || user.DisabledAt != null || user.NormalizedEmail != normalized
                || string.IsNullOrEmpty(user.Email) || string.IsNullOrEmpty(user.PasswordHash)
                || user.EmailConfirmed != (purpose == IdentityChallengeKind.RecoverPassword)
                || (purpose == IdentityChallengeKind.RecoverPassword && user.TwoFactorEnabled))
                return RegistrationStatus.Accepted;
            recipient = user.Email;
            var now = clock.GetUtcNow();
            var history = db.IdentityChallenges.Where(x => x.UserId == user.Id && x.Kind == purpose);
            if (await history.AnyAsync(x => x.CreatedAt > now - DeliveryCooldown, ct)
                || await history.CountAsync(x => x.CreatedAt > now.AddDays(-1), ct) >= MaxDeliveriesPerDay)
                return RegistrationStatus.Accepted;
            var version = Guid.NewGuid();
            // Supersede even expired or attempt-exhausted outstanding challenges for this purpose.
            await history.Where(x => x.ConsumedAt == null)
                .ExecuteUpdateAsync(set => set.SetProperty(x => x.ConsumedAt, (DateTimeOffset?)now)
                    .SetProperty(x => x.Version, version), ct);
            secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            challenge = new IdentityChallenge
            {
                UserId = user.Id, Kind = purpose, CreatedAt = now, MaxAttempts = MaxAttempts,
                ExpiresAt = now + (purpose == IdentityChallengeKind.VerifyEmail ? Lifetime : RecoveryLifetime)
            };
            challenge.Digest = Digest(challenge, user, secret);
            db.IdentityChallenges.Add(challenge);
            await db.SaveChangesAsync(ct);
            if (mailbox is ITransactionalAccountMailbox)
                await mailbox.DeliverAsync(recipient, challenge.Kind, challenge.Id, secret, challenge.ExpiresAt, ct);
            await tx.CommitAsync(ct);
        }
        if (mailbox is not ITransactionalAccountMailbox) await DeliverAsync(recipient, challenge, secret, ct);
        return RegistrationStatus.Accepted;
    }

    // A valid mailbox secret AND knowledge of the registration password are required.
    public async Task<bool> VerifyAsync(Guid challengeId, string? secret, string? password, CancellationToken ct = default)
    {
        if (challengeId == Guid.Empty || string.IsNullOrEmpty(password) || password.Length > 256) return false;
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var (user, challenge) = await LockChallengeAsync(challengeId, IdentityChallengeKind.VerifyEmail, ct);
        if (challenge is null || user is null || user.EmailConfirmed) return false;
        var valid = Matches(challenge, user, secret) && await users.CheckPasswordAsync(user, password);
        var now = clock.GetUtcNow();
        if (!await RecordAttemptAsync(challenge, valid, now, ct)) return false;
        if (valid)
        {
            user.EmailConfirmed = true;
            user.UpdatedAt = now;
            if (!(await users.UpdateAsync(user)).Succeeded) return false;
        }
        await tx.CommitAsync(ct);
        return valid;
    }

    public async Task<bool> ResetPasswordAsync(Guid challengeId, string? secret, string? newPassword,
        CancellationToken ct = default)
    {
        if (challengeId == Guid.Empty || string.IsNullOrEmpty(newPassword) || newPassword.Length > 256) return false;
        string recipient;
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            var (user, challenge) = await LockChallengeAsync(challengeId, IdentityChallengeKind.RecoverPassword, ct);
            if (user is null || challenge is null || !user.EmailConfirmed || user.TwoFactorEnabled || string.IsNullOrEmpty(user.Email)
                || string.IsNullOrEmpty(user.PasswordHash)) return false;
            recipient = user.Email;
            var valid = Matches(challenge, user, secret);
            var now = clock.GetUtcNow();
            if (!await RecordAttemptAsync(challenge, valid, now, ct)) return false;
            if (!valid)
            {
                await tx.CommitAsync(ct);
                return false;
            }
            // Use Identity's standard password validation, hashing and security-stamp rotation.
            // The Identity reset token is generated and consumed internally, never delivered or stored.
            var identityToken = await users.GeneratePasswordResetTokenAsync(user);
            user.UpdatedAt = now;
            user.AccessFailedCount = 0;
            user.LockoutEnd = null;
            if (!(await users.ResetPasswordAsync(user, identityToken, newPassword)).Succeeded)
                return false; // Roll back consumption and all account changes on validation/concurrency failure.

            var version = Guid.NewGuid();
            await db.IdentityChallenges.Where(x => x.UserId == user.Id && x.ConsumedAt == null)
                .ExecuteUpdateAsync(set => set.SetProperty(x => x.ConsumedAt, (DateTimeOffset?)now)
                    .SetProperty(x => x.Version, version), ct);
            await db.IdentitySessions.Where(x => x.UserId == user.Id && x.RevokedAt == null)
                .ExecuteUpdateAsync(set => set.SetProperty(x => x.RevokedAt, (DateTimeOffset?)now)
                    .SetProperty(x => x.Version, version), ct);
            // Provider APIs use the same scoped AppDbContext transaction. Never revoke by client or null subject.
            var subject = user.Id.ToString("D");
            await authorizations.RevokeBySubjectAsync(subject, ct);
            await tokens.RevokeBySubjectAsync(subject, ct);
            if (mailbox is ITransactionalAccountMailbox) await mailbox.NotifyPasswordChangedAsync(recipient, ct);
            await tx.CommitAsync(ct);
        }
        // Do not auto-login. Send a separate non-secret notice after commit.
        try { if (mailbox is not ITransactionalAccountMailbox) await mailbox.NotifyPasswordChangedAsync(recipient, ct); }
        catch (AccountMailboxUnavailableException) { logger.LogWarning("Password-change notification unavailable."); }
        return true;
    }

    private async Task<(ApplicationUser? User, IdentityChallenge? Challenge)> LockChallengeAsync(
        Guid challengeId, IdentityChallengeKind purpose, CancellationToken ct)
    {
        var userId = await db.IdentityChallenges.AsNoTracking()
            .Where(x => x.Id == challengeId && x.Kind == purpose).Select(x => (Guid?)x.UserId).SingleOrDefaultAsync(ct);
        if (userId is null) return (null, null);
        var user = await IdentityAccountLock.AcquireAsync(db, userId.Value, ct);
        if (user is null || user.DisabledAt != null) return (null, null);
        var now = clock.GetUtcNow();
        var challenge = await db.IdentityChallenges.AsNoTracking().SingleOrDefaultAsync(x =>
            x.Id == challengeId && x.Kind == purpose && x.UserId == user.Id
            && x.ConsumedAt == null && x.ExpiresAt > now && x.CreatedAt <= now && x.Attempts < x.MaxAttempts, ct);
        return (user, challenge);
    }

    private async Task<bool> RecordAttemptAsync(IdentityChallenge challenge, bool valid, DateTimeOffset now, CancellationToken ct)
    {
        var eligible = db.IdentityChallenges.Where(x => x.Id == challenge.Id && x.UserId == challenge.UserId
            && x.Kind == challenge.Kind && x.Version == challenge.Version && x.ConsumedAt == null
            && x.ExpiresAt > now && x.Attempts < x.MaxAttempts);
        var version = Guid.NewGuid();
        var changed = valid
            ? await eligible.ExecuteUpdateAsync(set => set.SetProperty(x => x.ConsumedAt, (DateTimeOffset?)now)
                .SetProperty(x => x.Version, version), ct)
            : await eligible.ExecuteUpdateAsync(set => set.SetProperty(x => x.Attempts, x => x.Attempts + 1)
                .SetProperty(x => x.Version, version), ct);
        return changed == 1;
    }

    private static bool Matches(IdentityChallenge challenge, ApplicationUser user, string? secret)
        => secret?.Length == 64 && CryptographicOperations.FixedTimeEquals(
            Convert.FromHexString(challenge.Digest), Convert.FromHexString(Digest(challenge, user, secret)));

    private async Task DeliverAsync(string recipient, IdentityChallenge challenge, string secret, CancellationToken ct)
    {
        try { await mailbox.DeliverAsync(recipient, challenge.Kind, challenge.Id, secret, challenge.ExpiresAt, ct); }
        catch (AccountMailboxUnavailableException) { logger.LogWarning("Account challenge delivery unavailable."); }
    }

    // Purpose, recipient identity, and security stamp binding invalidates altered account or purpose.
    private static string Digest(IdentityChallenge challenge, ApplicationUser user, string secret)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            $"ysuper:email:v1|{challenge.Id:D}|{challenge.UserId:D}|{(int)challenge.Kind}|{user.NormalizedEmail}|{user.SecurityStamp}|{secret}")));
}
