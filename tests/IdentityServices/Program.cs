using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using YSuper_BE.Data;
using YSuper_BE.Modules.Identity;
using YSuper_BE.Modules.Users;

// No cloud access, no real emails. Identity schema has been applied by the same job's foundation test.
if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true")
    throw new InvalidOperationException("Fixture only.");
var services = new ServiceCollection();
services.AddLogging();
services.AddDbContext<AppDbContext>(options =>
{
    options.UseNpgsql("Host=127.0.0.1;Port=5432;Database=ysuper_ci;Username=ysuper_ci;Password=fixture_only_password");
    options.UseOpenIddict();
});
var clock = new FixtureClock(DateTimeOffset.UtcNow);
services.AddSingleton<TimeProvider>(clock);
services.AddIdentityFoundation();
await using var provider = services.BuildServiceProvider();
await using var scope = provider.CreateAsyncScope();
var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
await using var transaction = await db.Database.BeginTransactionAsync();
var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
var profiles = scope.ServiceProvider.GetRequiredService<ProfileService>();
var sessions = scope.ServiceProvider.GetRequiredService<SessionLifecycleService>();
async Task<ApplicationUser> MakeUser(string label, bool verified = true)
{
    var email = label + "@example.invalid";
    var user = new ApplicationUser { Id=Guid.NewGuid(), Email=email, UserName=email, EmailConfirmed=verified,
        Profile=new UserProfile { DisplayName=label } };
    var password = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24)) + "Aa1!";
    Check((await users.CreateAsync(user,password)).Succeeded && user.PasswordHash != password,
        "Identity password hash and profile created");
    return user;
}
var a = await MakeUser("account-a");
var b = await MakeUser("account-b");
var unverified = await MakeUser("unverified", false);
var pa = Principal(a.Id);
var pb = Principal(b.Id);
var guest = new ClaimsPrincipal(new ClaimsIdentity());
var profileA = await profiles.GetAsync(pa);
var profileB = await profiles.GetAsync(pb);
Check(profileA?.DisplayName == "account-a" && profileB?.DisplayName == "account-b", "subject-based profile read");
Check(await profiles.GetAsync(guest) is null, "guest profile denied");
Check(await profiles.GetAsync(Principal(unverified.Id)) is null, "unverified profile denied");
Check((await profiles.UpdateDisplayNameAsync(pa, "  Updated A  ", profileA!.Version)).Status == ProfileWriteStatus.Updated,
    "allowed profile field updated");
Check((await profiles.UpdateDisplayNameAsync(pa, "stale", profileA.Version)).Status == ProfileWriteStatus.NotFoundOrConflict,
    "stale write denied");
Check((await profiles.UpdateDisplayNameAsync(pa, "wrong version", profileB!.Version)).Status == ProfileWriteStatus.NotFoundOrConflict,
    "another account version denied");
Check((await profiles.GetAsync(pb))?.DisplayName == "account-b", "account B unchanged");
Check((await profiles.UpdateDisplayNameAsync(pa, new string('a',81), Guid.NewGuid())).Status == ProfileWriteStatus.Invalid,
    "profile length validated");
Check(await sessions.CreateAsync(pa,Guid.NewGuid().ToString(),"fixture-client",null) is null,
    "wrong credential stamp denied");
var sa = await sessions.CreateAsync(pa,a.SecurityStamp!,"fixture-client","device A");
var sb = await sessions.CreateAsync(pb,b.SecurityStamp!,"fixture-client","device B");
var second = await sessions.CreateAsync(pa,a.SecurityStamp!,"fixture-client","device A2");
Check(sa is not null && sb is not null && second is not null, "distinct device sessions");
Check(sa!.ExpiresAt-sa.CreatedAt == TimeSpan.FromDays(7), "absolute expiry seven days");
Check(await sessions.CreateAsync(Principal(unverified.Id),unverified.SecurityStamp!,"fixture-client",null) is null, "unverified cannot create session");
Check(await sessions.IsActiveAsync(pa,sa.Id,"fixture-client"), "owned session active");
Check(!await sessions.IsActiveAsync(pb,sa.Id,"fixture-client"), "cross-account session denied");
Check(!await sessions.IsActiveAsync(pa,sa.Id,"other-client"), "wrong client denied");
Check(await sessions.RevokeOneAsync(pb,sa.Id) == 0, "cross-account revoke denied");
clock.Advance(TimeSpan.FromDays(1));
Check(await sessions.TouchAsync(pa,sa.Id,"fixture-client"), "owned session activity update");
Check(await sessions.RevokeOneAsync(pa,sa.Id)==1 && !await sessions.IsActiveAsync(pa,sa.Id,"fixture-client"),
    "revoke one server-side immediate denial");
Check(await sessions.RevokeOneAsync(pa,sa.Id)==0, "revoke idempotent");
Check(await sessions.IsActiveAsync(pa,second!.Id,"fixture-client"), "another session still active");
Check(await sessions.RevokeAllAsync(pa)==1 && !await sessions.IsActiveAsync(pa,second.Id,"fixture-client"),
    "logout all owned sessions");
Check(await sessions.IsActiveAsync(pb,sb!.Id,"fixture-client"), "other account session remains active");
clock.Advance(TimeSpan.FromDays(6));
Check(!await sessions.IsActiveAsync(pb,sb.Id,"fixture-client") && !await sessions.TouchAsync(pb,sb.Id,"fixture-client"), "absolute expiry denies touch/validation");
b.DisabledAt=clock.GetUtcNow();
await users.UpdateAsync(b);
Check(await profiles.GetAsync(pb) is null && await sessions.CreateAsync(pb,b.SecurityStamp!,"fixture-client",null) is null, "disabled user denied");
await transaction.RollbackAsync();
Console.WriteLine("PASS domain identity services; no test data persisted. OIDC wire refresh/revocation not tested here.");

static ClaimsPrincipal Principal(Guid id) => new(new ClaimsIdentity([new Claim("sub",id.ToString("D"))],"fixture-validated"));
static void Check(bool condition,string label) { if (!condition) throw new InvalidOperationException(label); Console.WriteLine("PASS "+label); }
sealed class FixtureClock(DateTimeOffset utc) : TimeProvider
{
    public override DateTimeOffset GetUtcNow()=>utc;
    public void Advance(TimeSpan amount)=>utc+=amount;
}
