using Microsoft.EntityFrameworkCore;
using YSuper_BE.Data;

namespace YSuper_BE.Modules.Identity;

// All credential mutation and session creation paths must lock the same account row
// before reading or changing security-sensitive state. PostgreSQL, explicit transaction.
internal static class IdentityAccountLock
{
    internal static async Task<ApplicationUser?> AcquireAsync(AppDbContext db, Guid id, CancellationToken ct)
    {
        if (db.Database.CurrentTransaction is null)
            throw new InvalidOperationException("Account lock requires an active transaction.");
        var tracked = db.ChangeTracker.Entries<ApplicationUser>().Any(e => e.Entity.Id == id);
        var rows = await db.Users.FromSqlInterpolated(
            $"SELECT * FROM public.\"AspNetUsers\" WHERE \"Id\" = {id} FOR UPDATE")
            .AsTracking().ToListAsync(ct);
        var user = rows.SingleOrDefault();
        // A caller may already have tracked that user; refresh authoritative state under lock.
        if (user is not null && tracked) await db.Entry(user).ReloadAsync(ct);
        return user;
    }
}
