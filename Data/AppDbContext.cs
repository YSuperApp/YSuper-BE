using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using YSuper_BE.Modules.Identity;
using YSuper_BE.Modules.Users;

namespace YSuper_BE.Data;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options)
    : IdentityDbContext<ApplicationUser, IdentityRole<Guid>, Guid>(options), IDataProtectionKeyContext
{
    public DbSet<UserProfile> UserProfiles => Set<UserProfile>();
    public DbSet<IdentitySession> IdentitySessions => Set<IdentitySession>();
    public DbSet<IdentityChallenge> IdentityChallenges => Set<IdentityChallenge>();
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.Entity<ApplicationUser>(entity =>
        {
            entity.Property(x => x.Email).IsRequired();
            entity.Property(x => x.NormalizedEmail).IsRequired();
            entity.HasIndex(x => x.NormalizedEmail).IsUnique();
            entity.HasOne(x => x.Profile).WithOne()
                .HasForeignKey<UserProfile>(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });
        modelBuilder.Entity<UserProfile>(entity =>
        {
            entity.ToTable("UserProfiles");
            entity.HasKey(x => x.UserId);
            entity.Property(x => x.DisplayName).HasMaxLength(80).IsRequired();
            entity.Property(x => x.Version).IsConcurrencyToken();
        });
        modelBuilder.Entity<IdentitySession>(entity =>
        {
            entity.ToTable("IdentitySessions", table =>
            {
                table.HasCheckConstraint("CK_IdentitySessions_Expiry", "\"ExpiresAt\" > \"CreatedAt\" AND \"ExpiresAt\" <= \"CreatedAt\" + interval '7 days'");
                table.HasCheckConstraint("CK_IdentitySessions_Client", "length(\"ClientId\") > 0");
            });
            entity.HasKey(x => x.Id);
            entity.Property(x => x.ClientId).HasMaxLength(128).IsRequired();
            entity.Property(x => x.DeviceLabel).HasMaxLength(80);
            entity.Property(x => x.AuthorizationId).HasMaxLength(128);
            entity.Property(x => x.Version).IsConcurrencyToken();
            entity.HasIndex(x => new { x.UserId, x.RevokedAt });
            entity.HasIndex(x => x.ExpiresAt);
            entity.HasOne<ApplicationUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });
        modelBuilder.Entity<IdentityChallenge>(entity =>
        {
            entity.ToTable("IdentityChallenges", table =>
            {
                table.HasCheckConstraint("CK_IdentityChallenges_Expiry", "\"ExpiresAt\" > \"CreatedAt\"");
                table.HasCheckConstraint("CK_IdentityChallenges_Attempts", "\"Attempts\" >= 0 AND \"MaxAttempts\" > 0 AND \"Attempts\" <= \"MaxAttempts\"");
                table.HasCheckConstraint("CK_IdentityChallenges_Kind", "\"Kind\" IN (1,2)");
                table.HasCheckConstraint("CK_IdentityChallenges_Digest", "length(\"Digest\") = 64");
            });
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Digest).HasMaxLength(64).IsRequired();
            entity.Property(x => x.Version).IsConcurrencyToken();
            entity.HasIndex(x => x.Digest).IsUnique();
            entity.HasIndex(x => new { x.UserId, x.Kind, x.ConsumedAt });
            entity.HasIndex(x => x.ExpiresAt);
            entity.HasOne<ApplicationUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });
        // Keep Data Protection keys in their own table; actual cloud persistence must encrypt keys with a separate cert.
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(AppDbContext).Assembly);
    }
}
