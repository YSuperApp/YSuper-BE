namespace YSuper_BE.Modules.Identity;

// Server-side session per client/device. Token issuance/revocation not implemented by this entity alone.
public sealed class IdentitySession
{
    public const int AccessTokenMinutes = 15;
    public const int AbsoluteSessionDays = 7;
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public string ClientId { get; set; } = "";
    public string? DeviceLabel { get; set; }
    public string? AuthorizationId { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeenAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAt { get; set; } // assign CreatedAt.AddDays(AbsoluteSessionDays) in the session factory
    public DateTimeOffset? RevokedAt { get; set; }
    public Guid Version { get; set; } = Guid.NewGuid();
}
