using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection.Extensions;
using YSuper_BE.Modules.Users;
using YSuper_BE.Data;

namespace YSuper_BE.Modules.Identity;

public static class IdentityFoundation
{
    // No server endpoints, cookie login, signing keys, or email sender enabled by the schema foundation.
    // The next reviewed PR must configure persistent environment-specific certificates and DP encryption,
    // a restricted mailbox, session/token validation/revocation and the actual public flows.
    public static IServiceCollection AddIdentityFoundation(this IServiceCollection services)
    {
        services.AddIdentityCore<ApplicationUser>(options =>
        {
            options.User.RequireUniqueEmail = true;
            options.SignIn.RequireConfirmedEmail = true;
            options.Password.RequiredLength = 12;
            options.Password.RequiredUniqueChars = 4;
            options.Lockout.AllowedForNewUsers = true;
            options.Lockout.MaxFailedAccessAttempts = 5;
            options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
        }).AddRoles<IdentityRole<Guid>>()
          .AddEntityFrameworkStores<AppDbContext>();
        services.TryAddSingleton<TimeProvider>(TimeProvider.System);
        services.AddScoped<ProfileService>();
        services.AddScoped<SessionLifecycleService>();
        services.AddOpenIddict().AddCore(options => options.UseEntityFrameworkCore().UseDbContext<AppDbContext>());
        return services;
    }
}
