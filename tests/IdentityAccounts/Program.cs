using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using YSuper_BE.Data;
using YSuper_BE.Modules.Identity;

if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true")
    throw new InvalidOperationException("Isolated CI fixture only.");
var services = new ServiceCollection();
services.AddLogging();
services.AddDbContext<AppDbContext>(o =>
{
    o.UseNpgsql("Host=127.0.0.1;Port=5432;Database=ysuper_ci;Username=ysuper_ci;Password=fixture_only_password");
    o.UseOpenIddict();
});
var clock = new FixtureClock(DateTimeOffset.UtcNow);
var mailbox = new FixtureMailbox();
services.AddSingleton<TimeProvider>(clock);
services.AddIdentityFoundation();
services.AddSingleton<IAccountVerificationMailbox>(mailbox);
services.AddScoped<AccountVerificationService>();
await using var root = services.BuildServiceProvider();
var prefix = "account-" + Guid.NewGuid().ToString("N") + "-";
string Address(string s) => prefix + s + "@example.invalid";
var pw = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)) + "Aa1!";
var other = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)) + "Bb2!";
async Task<T> With<T>(Func<IServiceProvider, Task<T>> work)
{
    await using var scope = root.CreateAsyncScope();
    return await work(scope.ServiceProvider);
}
Task<RegistrationStatus> Register(string email, string p) => With(sp =>
    sp.GetRequiredService<AccountVerificationService>().RegisterAsync(email, p, "Fixture Account"));
Task<bool> Verify(Guid id, string secret, string password) => With(sp =>
    sp.GetRequiredService<AccountVerificationService>().VerifyAsync(id, secret, password));
Task<ApplicationUser?> User(string email) => With(sp =>
    sp.GetRequiredService<UserManager<ApplicationUser>>().FindByEmailAsync(email));
Task<IdentityChallenge> Challenge(Guid id) => With(sp =>
    sp.GetRequiredService<AppDbContext>().IdentityChallenges.AsNoTracking().SingleAsync(x => x.Id == id));
try
{
    Check(await Register(Address("invalid"), "short") == RegistrationStatus.Invalid && mailbox.Count == 0,
        "password policy applied before registration");
    Check(await Register(Address("a"), pw) == RegistrationStatus.Accepted, "valid registration accepted");
    var a = (await User(Address("a")))!;
    var ma = mailbox.Get(Address("a"));
    var ca = await Challenge(ma.Id);
    Check(!a.EmailConfirmed && a.PasswordHash != pw && a.PasswordHash is not null && ca.Digest != ma.Secret
        && ca.Digest.Length == 64 && ca.UserId == a.Id && ca.Kind == IdentityChallengeKind.VerifyEmail
        && ca.ExpiresAt-ca.CreatedAt == AccountVerificationService.Lifetime, "unconfirmed, hashed password and purpose-bound digest");
    Check(await With(sp => sp.GetRequiredService<SessionLifecycleService>().CreateAsync(
        new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub",a.Id.ToString("D"))], "fixture")), "client", null)) is null,
        "unverified account cannot create session");
    Check(await Register(Address("a").ToUpperInvariant(), other) == RegistrationStatus.Accepted
        && mailbox.Count == 1 && (await User(Address("a")))!.PasswordHash == a.PasswordHash,
        "normalized duplicate returns same status and does not overwrite/send");
    Check(await Register(Address("b"), pw) == RegistrationStatus.Accepted, "second independent account");
    var mb = mailbox.Get(Address("b"));
    Check(!await Verify(ma.Id, mb.Secret, pw) && (await Challenge(ma.Id)).Attempts == 1,
        "different account secret rejected");
    Check(!await Verify(ma.Id, ma.Secret, other) && (await Challenge(ma.Id)).Attempts == 2,
        "registration password required along with email proof");
    var race = await Task.WhenAll(Verify(ma.Id, ma.Secret, pw), Verify(ma.Id, ma.Secret, pw));
    Check(race.Count(x => x) == 1 && (await User(Address("a")))!.EmailConfirmed
        && (await Challenge(ma.Id)).ConsumedAt.HasValue, "exactly one concurrent confirmation commits");
    Check(!await Verify(ma.Id, ma.Secret, pw) && !(await User(Address("b")))!.EmailConfirmed,
        "replay rejected and other account unchanged");
    for (int i = 0; i < AccountVerificationService.MaxAttempts; i++)
        Check(!await Verify(mb.Id, new string('0', 64), pw), "invalid secret rejected");
    Check(!await Verify(mb.Id, mb.Secret, pw) && (await Challenge(mb.Id)).Attempts == AccountVerificationService.MaxAttempts,
        "attempt budget exhausted");
    Check(await Register(Address("expired"), pw) == RegistrationStatus.Accepted, "expiry fixture");
    var me = mailbox.Get(Address("expired"));
    clock.Advance(AccountVerificationService.Lifetime + TimeSpan.FromSeconds(1));
    Check(!await Verify(me.Id, me.Secret, pw) && !(await User(Address("expired")))!.EmailConfirmed,
        "expired secret rejected");
    Check(await Register(Address("changed"), pw) == RegistrationStatus.Accepted, "changed address fixture");
    var mc = mailbox.Get(Address("changed"));
    Check(await With(async sp =>
    {
        var manager = sp.GetRequiredService<UserManager<ApplicationUser>>();
        var u = (await manager.FindByEmailAsync(Address("changed")))!;
        return (await manager.SetEmailAsync(u, Address("new"))).Succeeded;
    }), "fixture email changed");
    Check(!await Verify(mc.Id, mc.Secret, pw) && !(await User(Address("new")))!.EmailConfirmed,
        "old proof cannot confirm new address");
    var duplicate = await Task.WhenAll(Register(Address("parallel"), pw), Register(Address("parallel"), pw));
    Check(duplicate.All(x=>x==RegistrationStatus.Accepted) && mailbox.HasExactlyOne(Address("parallel")),
        "concurrent duplicate registration accepted once without duplicate delivery");
    Check(!await Verify(Guid.NewGuid(), ma.Secret, pw), "unknown challenge rejected");
    Console.WriteLine("PASS isolated account verification. No public HTTP routes or external email.");
}
finally
{
    await With(async sp =>
    {
        var db = sp.GetRequiredService<AppDbContext>();
        return await db.Users.Where(x => x.Email!.StartsWith(prefix) && x.Email.EndsWith("@example.invalid")).ExecuteDeleteAsync();
    });
}

static void Check(bool condition, string label)
{
    if (!condition) throw new InvalidOperationException(label);
    Console.WriteLine("PASS " + label);
}

sealed class FixtureClock(DateTimeOffset utc) : TimeProvider
{
    public override DateTimeOffset GetUtcNow()=>utc;
    public void Advance(TimeSpan amount)=>utc+=amount;
}
sealed class FixtureMailbox : IAccountVerificationMailbox
{
    public sealed class Message(Guid id, string secret)
    {
        public Guid Id { get; } = id;
        public string Secret { get; } = secret;
    }
    private readonly ConcurrentDictionary<string, Message> messages = new(StringComparer.OrdinalIgnoreCase);
    public int Count => messages.Count;
    public Message Get(string email) => messages[email];
    public bool HasExactlyOne(string email) => messages.ContainsKey(email);
    public Task DeliverAsync(string recipient, Guid challengeId, string secret, DateTimeOffset expiresAt, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!recipient.EndsWith("@example.invalid", StringComparison.OrdinalIgnoreCase)
            || !messages.TryAdd(recipient, new Message(challengeId, secret)))
            throw new InvalidOperationException("Fixture mailbox rejected delivery.");
        return Task.CompletedTask;
    }
}
