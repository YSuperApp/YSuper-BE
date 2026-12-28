using Microsoft.AspNetCore.Identity;
using YSuper_BE.Modules.Users;

namespace YSuper_BE.Modules.Identity;

// Authoritative subject is the immutable opaque Guid. Email is only a credential identifier.
public sealed class ApplicationUser : IdentityUser<Guid>
{
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? DisabledAt { get; set; }
    public UserProfile? Profile { get; set; }
}
