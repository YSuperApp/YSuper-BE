namespace YSuper_BE.Modules.Identity;

public enum IdentityChallengeKind { VerifyEmail = 1, RecoverPassword = 2 }

// Digest only (hex SHA-256 of a cryptographically random challenge); never raw recovery/verification secret.
// Challenge consumption must be transactional with the user/security-stamp update and enforce expiry/attempts.
public sealed class IdentityChallenge
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public IdentityChallengeKind Kind { get; set; }
    public string Digest { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAt { get; set; }
    public int Attempts { get; set; }
    public int MaxAttempts { get; set; } = 5;
    public DateTimeOffset? ConsumedAt { get; set; }
    public Guid Version { get; set; } = Guid.NewGuid();
}
