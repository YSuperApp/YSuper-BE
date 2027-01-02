using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.DataProtection;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using YSuper_BE.Data;
using YSuper_BE.Modules.Identity;

if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true")
    throw new InvalidOperationException("Isolated CI fixture only.");
// One in-process HTTP fixture; never contacts a provider or requires a credential.
var sandboxConfig = new Dictionary<string,string?> {
    ["IdentityServer:UserFlows:Enabled"] = "true",
    ["IdentityServer:UserFlows:ClientId"] = "ysuper-web-dev",
    ["IdentityServer:UserFlows:RedirectUri"] = "https://ysuper-fe-dev.vercel.app/api/auth-callback",
    ["IdentityServer:UserFlows:TestEmails:0"] = "phase2-a@example.invalid",
    ["IdentityServer:UserFlows:TestEmails:1"] = "phase2-b@example.invalid",
    ["IdentityServer:UserFlows:MailboxMode"] = "MailtrapSandbox",
    ["IdentityServer:UserFlows:Sandbox:Id"] = "123",
    ["IdentityServer:UserFlows:Sandbox:ApiToken"] = "fixture-only"
};
var config = new ConfigurationBuilder().AddInMemoryCollection(sandboxConfig).Build();
var sandboxSettings = IdentityHttpOptions.Load(config,new Uri("https://ysuper-be-dev.onrender.com/"))!;
var manualSandboxConfig = new Dictionary<string,string?>(sandboxConfig) {
    ["IdentityServer:UserFlows:TestEmails:2"] = "tan@example.invalid"
};
var manualSandboxSettings = IdentityHttpOptions.Load(
    new ConfigurationBuilder().AddInMemoryCollection(manualSandboxConfig).Build(), sandboxSettings.Issuer)!;
var manualHandler = new FixtureSandboxHandler();
using (var manualMailbox = new MailtrapSandboxMailbox(new HttpClient(manualHandler),manualSandboxSettings,TimeProvider.System))
{
    await manualMailbox.NotifyPasswordChangedAsync("tan@example.invalid",default);
    using var payload = JsonDocument.Parse(manualHandler.Body!);
    Check(manualHandler.Calls == 1 &&
        payload.RootElement.GetProperty("to")[0].GetProperty("email").GetString() == "tan@example.invalid",
        "sandbox accepts the configured manual DEV recipient");
}
foreach (var invalidAddress in new[] { "another-tester@example.invalid", "tester@real.example" })
{
    var invalidConfig = new Dictionary<string,string?>(sandboxConfig) {
        ["IdentityServer:UserFlows:TestEmails:2"] = invalidAddress
    };
    try {
        IdentityHttpOptions.Load(new ConfigurationBuilder().AddInMemoryCollection(invalidConfig).Build(),sandboxSettings.Issuer);
        throw new Exception("sandbox must reject an unapproved manual recipient");
    } catch (InvalidOperationException) { Check(true,"sandbox rejects an unapproved manual recipient at configuration validation"); }
}
var handler = new FixtureSandboxHandler();
using (var sandboxAdapter = new MailtrapSandboxMailbox(new HttpClient(handler),sandboxSettings,TimeProvider.System))
{
    var fixtureId = Guid.NewGuid();
    var fixtureSecret = new string('a',64);
    await sandboxAdapter.DeliverAsync("phase2-a@example.invalid",IdentityChallengeKind.VerifyEmail,fixtureId,
        fixtureSecret,DateTimeOffset.UtcNow.AddMinutes(5),default);
    using var payload = JsonDocument.Parse(handler.Body!);
    Check(handler.Calls == 1 && handler.Uri == "https://sandbox.api.mailtrap.io/api/send/123" &&
        handler.Auth == "Bearer fixture-only" && payload.RootElement.GetProperty("to")[0].GetProperty("email").GetString() ==
        "phase2-a@example.invalid" && payload.RootElement.GetProperty("text").GetString()!.Contains(fixtureId.ToString("D")) &&
        payload.RootElement.GetProperty("text").GetString()!.Contains(fixtureSecret),
        "sandbox exact HTTPS endpoint and synthetic verification payload (no network)");
    try {
        await sandboxAdapter.NotifyPasswordChangedAsync("not-allowlisted@example.invalid",default);
        throw new Exception("allowlist should reject");
    } catch (AccountMailboxUnavailableException) { Check(handler.Calls==1,"sandbox rejects non-allowlisted recipient before HTTP"); }
    handler.Status = HttpStatusCode.TooManyRequests;
    try {
        await sandboxAdapter.NotifyPasswordChangedAsync("phase2-b@example.invalid",default);
        throw new Exception("sandbox transport rejection should be normalized");
    } catch (AccountMailboxUnavailableException) { Check(handler.Calls==2,"sandbox provider failure sanitized, no automatic resend"); }
}
try {
    IdentityHttpOptions.Load(config,new Uri("https://production.example.invalid/"));
    throw new Exception("sandbox must reject other issuer");
} catch (InvalidOperationException) { Check(true,"sandbox mode rejects non-DEV issuer"); }
var services = new ServiceCollection();
var revokeFault = new FixtureRevocationFault();
services.AddLogging();
services.AddDbContext<AppDbContext>(o =>
{
    o.UseNpgsql("Host=127.0.0.1;Port=5432;Database=ysuper_ci;Username=ysuper_ci;Password=fixture_only_password");
    o.UseOpenIddict();
    o.AddInterceptors(revokeFault);
});
var clock = new FixtureClock(DateTimeOffset.UtcNow);
var mailbox = new FixtureMailbox();
services.AddSingleton<TimeProvider>(clock);
services.AddIdentityFoundation();
// Test only: Identity's internal reset-token provider, never configured in the gated cloud host.
services.AddDataProtection().UseEphemeralDataProtectionProvider();
new IdentityBuilder(typeof(ApplicationUser), services).AddDefaultTokenProviders();
services.AddSingleton<IAccountVerificationMailbox>(mailbox);
services.AddScoped<AccountVerificationService>();
services.AddSingleton<CredentialDummyHash>();
services.AddScoped<CredentialLoginService>();
await using var root = services.BuildServiceProvider();
var prefix = "account-" + Guid.NewGuid().ToString("N") + "-";
string Address(string s) => prefix + s + "@example.invalid";
// Exact minimum-length, single-character-class passwords exercise the owner-approved policy in isolated CI only.
var pw = new string(Enumerable.Range(0,8).Select(_ => (char)('a' + RandomNumberGenerator.GetInt32(26))).ToArray());
var other = new string(Enumerable.Range(0,8).Select(_ => (char)('0' + RandomNumberGenerator.GetInt32(10))).ToArray());
async Task<T> With<T>(Func<IServiceProvider, Task<T>> work)
{
    await using var scope = root.CreateAsyncScope();
    return await work(scope.ServiceProvider);
}
Task<RegistrationStatus> Register(string email, string p) => With(sp =>
    sp.GetRequiredService<AccountVerificationService>().RegisterAsync(email, p, "Fixture Account"));
Task<bool> Verify(Guid id, string secret, string password) => With(sp =>
    sp.GetRequiredService<AccountVerificationService>().VerifyAsync(id, secret, password));
Task<RegistrationStatus> Resend(string email) => With(sp =>
    sp.GetRequiredService<AccountVerificationService>().ResendVerificationAsync(email));
Task<RegistrationStatus> Recover(string email) => With(sp =>
    sp.GetRequiredService<AccountVerificationService>().RequestRecoveryAsync(email));
Task<bool> Reset(Guid id, string secret, string password) => With(sp =>
    sp.GetRequiredService<AccountVerificationService>().ResetPasswordAsync(id, secret, password));
Task<ApplicationUser?> User(string email) => With(sp =>
    sp.GetRequiredService<UserManager<ApplicationUser>>().FindByEmailAsync(email));
Task<IdentityChallenge> Challenge(Guid id) => With(sp =>
    sp.GetRequiredService<AppDbContext>().IdentityChallenges.AsNoTracking().SingleAsync(x => x.Id == id));
var clientId = prefix + "client";
string? applicationId = null;
string? authorizationA = null, authorizationB = null, tokenA = null, refreshA = null, tokenB = null;
ClaimsPrincipal Principal(Guid id) => new(new ClaimsIdentity([new Claim("sub", id.ToString("D"))], "fixture"));
Task<SessionView?> Session(Guid id) => With(async sp => {
    var user=await sp.GetRequiredService<UserManager<ApplicationUser>>().FindByIdAsync(id.ToString("D"));
    return await sp.GetRequiredService<SessionLifecycleService>().CreateAsync(Principal(id),user!.SecurityStamp!,clientId,null);
});
Task<CredentialSession?> Login(string email,string password,string? client=null) => With(sp =>
    sp.GetRequiredService<CredentialLoginService>().LoginAsync(email,password,client??clientId,"fixture device"));
Task<bool> Active(Guid id,Guid session) => With(sp => sp.GetRequiredService<SessionLifecycleService>()
    .IsActiveAsync(Principal(id),session,clientId));
Task<bool> Password(string email,string p) => With(async sp => {
    var manager=sp.GetRequiredService<UserManager<ApplicationUser>>();
    var user=(await manager.FindByEmailAsync(email))!;
    return await manager.CheckPasswordAsync(user,p);
});
async Task<string> MakeAuthorization(Guid userId)
{
    return await With(async sp => {
        var manager=sp.GetRequiredService<IOpenIddictAuthorizationManager>();
        var entity=await manager.CreateAsync(new OpenIddictAuthorizationDescriptor {
            ApplicationId=applicationId, Subject=userId.ToString("D"), Status=Statuses.Valid, Type=AuthorizationTypes.Permanent,
            CreationDate=clock.GetUtcNow()
        });
        return (await manager.GetIdAsync(entity))!;
    });
}
async Task<string> MakeToken(Guid userId,string authorization,string type)
{
    return await With(async sp => {
        var manager=sp.GetRequiredService<IOpenIddictTokenManager>();
        var entity=await manager.CreateAsync(new OpenIddictTokenDescriptor {
            ApplicationId=applicationId, AuthorizationId=authorization, Subject=userId.ToString("D"),
            Status=Statuses.Valid, Type=type, CreationDate=clock.GetUtcNow(),
            ExpirationDate=clock.GetUtcNow().AddMinutes(15)
        });
        return (await manager.GetIdAsync(entity))!;
    });
}
Task<bool> TokenStatus(string id,string status)=>With(async sp=>{
    var manager=sp.GetRequiredService<IOpenIddictTokenManager>();
    var entity=(await manager.FindByIdAsync(id))!;
    return await manager.HasStatusAsync(entity,status);
});
Task<bool> AuthorizationStatus(string id,string status)=>With(async sp=>{
    var manager=sp.GetRequiredService<IOpenIddictAuthorizationManager>();
    var entity=(await manager.FindByIdAsync(id))!;
    return await manager.HasStatusAsync(entity,status);
});
try
{
    Check(await Register(Address("invalid"), "abcdefg") == RegistrationStatus.Invalid && mailbox.Count == 0,
        "seven-character password rejected before registration");
    Check(await Register(Address("a"), pw) == RegistrationStatus.Accepted, "eight lowercase characters accepted without composition requirement");
    var a = (await User(Address("a")))!;
    var ma = mailbox.Get(Address("a"));
    var ca = await Challenge(ma.Id);
    Check(!a.EmailConfirmed && a.PasswordHash != pw && a.PasswordHash is not null && ca.Digest != ma.Secret
        && ca.Digest.Length == 64 && ca.UserId == a.Id && ca.Kind == IdentityChallengeKind.VerifyEmail
        && ca.ExpiresAt-ca.CreatedAt == AccountVerificationService.Lifetime, "unconfirmed, hashed password and purpose-bound digest");
    Check(await With(sp => sp.GetRequiredService<SessionLifecycleService>().CreateAsync(
        new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub",a.Id.ToString("D"))], "fixture")), a.SecurityStamp!, "client", null)) is null,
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
    // Resend is generic and does not create a second challenge during cooldown.
    var missing=Address("missing");
    Check(await Resend(missing)==RegistrationStatus.Accepted
        && await Resend(Address("a"))==RegistrationStatus.Accepted
        && await Recover(missing)==RegistrationStatus.Accepted
        && await Recover(Address("b"))==RegistrationStatus.Accepted
        && mailbox.Deliveries(Address("a"),IdentityChallengeKind.VerifyEmail)==1
        && mailbox.Deliveries(Address("b"),IdentityChallengeKind.RecoverPassword)==0,
        "generic response; verified resend and unverified recovery suppressed");
    Check(await Register(Address("resend"),pw)==RegistrationStatus.Accepted,"register resend fixture");
    var old=mailbox.Get(Address("resend"));
    Check(await Resend(Address("resend"))==RegistrationStatus.Accepted
        && mailbox.Deliveries(Address("resend"),IdentityChallengeKind.VerifyEmail)==1,"resend cooldown");
    clock.Advance(AccountVerificationService.DeliveryCooldown+TimeSpan.FromSeconds(1));
    var resends=await Task.WhenAll(Resend(Address("resend")),Resend(Address("resend")));
    var newer=mailbox.Get(Address("resend"));
    Check(resends.All(x=>x==RegistrationStatus.Accepted) && newer.Id!=old.Id
        && mailbox.Deliveries(Address("resend"),IdentityChallengeKind.VerifyEmail)==2
        && (await Challenge(old.Id)).ConsumedAt.HasValue,"concurrent resend delivers only one replacement");
    Check(!await Verify(old.Id,old.Secret,pw) && await Verify(newer.Id,newer.Secret,pw),"old verification superseded; replacement works");

    Check(await Register(Address("budget"),pw)==RegistrationStatus.Accepted,"delivery-budget fixture");
    for(int i=1;i<AccountVerificationService.MaxDeliveriesPerDay;i++){
        clock.Advance(AccountVerificationService.DeliveryCooldown+TimeSpan.FromSeconds(1));
        await Resend(Address("budget"));
    }
    clock.Advance(AccountVerificationService.DeliveryCooldown+TimeSpan.FromSeconds(1));
    Check(await Resend(Address("budget"))==RegistrationStatus.Accepted
        && mailbox.Deliveries(Address("budget"),IdentityChallengeKind.VerifyEmail)==AccountVerificationService.MaxDeliveriesPerDay,
        "rolling daily delivery budget");

    // Prepare two independent confirmed users, device sessions and synthetic OpenIddict entries.
    Check(await Register(Address("control"),pw)==RegistrationStatus.Accepted,"control registration");
    var controlMail=mailbox.Get(Address("control"));
    Check(await Verify(controlMail.Id,controlMail.Secret,pw),"control verified");
    var b=(await User(Address("control")))!;
    var s1=(await Session(a.Id))!.Id;
    var s2=(await Session(a.Id))!.Id;
    var s3=(await Session(b.Id))!.Id;
    applicationId=await With(async sp=>{
        var manager=sp.GetRequiredService<IOpenIddictApplicationManager>();
        var entity=await manager.CreateAsync(new OpenIddictApplicationDescriptor {
            ClientId=clientId, ClientType=ClientTypes.Public, DisplayName="CI-only recovery fixture"
        });
        return (await manager.GetIdAsync(entity))!;
    });
    // Actual credential verification (internal only, no cookie/token endpoint).
    Check(await Login(Address("missing"),pw) is null && await Login(Address("b"),pw) is null
        && await Login(Address("a"),pw,"unregistered-client") is null,
        "unknown account, unverified account and unregistered client denied generically");
    var authenticated=await Login(Address("a").ToUpperInvariant(),pw);
    Check(authenticated?.UserId==a.Id && await Active(a.Id,authenticated.Session.Id)
        && authenticated.Session.ExpiresAt-authenticated.Session.CreatedAt==TimeSpan.FromDays(7),
        "valid credentials create owned seven-day session for normalized email");
    Check(await Login(Address("a"),other) is null && (await User(Address("a")))!.AccessFailedCount==1,
        "invalid credential increments Identity failure count");
    Check(await Login(Address("a"),pw) is not null && (await User(Address("a")))!.AccessFailedCount==0,
        "correct credential resets failure count");
    Check(await Register(Address("lockout"),pw)==RegistrationStatus.Accepted,"lockout account fixture");
    var lockMail=mailbox.Get(Address("lockout"));
    Check(await Verify(lockMail.Id,lockMail.Secret,pw),"lockout account verified");
    var failLogins=await Task.WhenAll(Enumerable.Range(0,5).Select(_=>Login(Address("lockout"),other)));
    var locked=(await User(Address("lockout")))!;
    var remaining=locked.LockoutEnd-DateTimeOffset.UtcNow;
    Check(failLogins.All(x=>x is null) && remaining>TimeSpan.FromMinutes(14)
        && remaining<=TimeSpan.FromMinutes(15) && await Login(Address("lockout"),pw) is null,
        "five concurrent failures lock account for 15 minutes, including correct password");
    Check(await Login(Address("control"),pw) is not null,"other account unaffected by lockout");
    Check(await With(async sp=>{
        var mgr=sp.GetRequiredService<UserManager<ApplicationUser>>();
        var user=(await mgr.FindByEmailAsync(Address("lockout")))!;
        return (await mgr.SetLockoutEndDateAsync(user,DateTimeOffset.UtcNow.AddSeconds(-1))).Succeeded;
    }) && await Login(Address("lockout"),pw) is not null,"expired lockout permits valid login");
    Check(await With(async sp=>{
        var mgr=sp.GetRequiredService<UserManager<ApplicationUser>>();
        var user=(await mgr.FindByEmailAsync(Address("lockout")))!;
        user.DisabledAt=clock.GetUtcNow();
        return (await mgr.UpdateAsync(user)).Succeeded;
    }) && await Login(Address("lockout"),pw) is null,"disabled account denied");
    Check(await Register(Address("mfa"),pw)==RegistrationStatus.Accepted,"MFA fixture");
    var mfaMail=mailbox.Get(Address("mfa"));
    Check(await Verify(mfaMail.Id,mfaMail.Secret,pw),"MFA fixture confirmed");
    Check(await With(async sp=>{
        var mgr=sp.GetRequiredService<UserManager<ApplicationUser>>();
        var user=(await mgr.FindByEmailAsync(Address("mfa")))!;
        return (await mgr.SetTwoFactorEnabledAsync(user,true)).Succeeded;
    }) && await Login(Address("mfa"),pw) is null && await Recover(Address("mfa"))==RegistrationStatus.Accepted
        && mailbox.Deliveries(Address("mfa"),IdentityChallengeKind.RecoverPassword)==0,
        "enabled MFA fails closed pending separate verified flow");
    var fakePrincipal=new ClaimsPrincipal(new[] {new ClaimsIdentity([], "fixture"),
        new ClaimsIdentity([new Claim("sub",a.Id.ToString("D"))])});
    Check(AuthenticatedSubject.Read(fakePrincipal) is null,"unauthenticated identity cannot supply subject");
    authorizationA=await MakeAuthorization(a.Id);
    authorizationB=await MakeAuthorization(b.Id);
    tokenA=await MakeToken(a.Id,authorizationA,TokenTypeHints.AccessToken);
    refreshA=await MakeToken(a.Id,authorizationA,TokenTypeHints.RefreshToken);
    tokenB=await MakeToken(b.Id,authorizationB,TokenTypeHints.AccessToken);
    var before=(await User(Address("a")))!;
    var recoveryRace=await Task.WhenAll(Recover(Address("a")),Recover(Address("a")));
    var recovery=mailbox.Get(Address("a"),IdentityChallengeKind.RecoverPassword);
    var challenge=await Challenge(recovery.Id);
    Check(recoveryRace.All(x=>x==RegistrationStatus.Accepted)
        && mailbox.Deliveries(Address("a"),IdentityChallengeKind.RecoverPassword)==1
        && challenge.Kind==IdentityChallengeKind.RecoverPassword && challenge.Digest!=recovery.Secret
        && challenge.ExpiresAt-challenge.CreatedAt==AccountVerificationService.RecoveryLifetime,
        "single recovery delivery, purpose-bound digest and 15m expiry");
    Check(await Active(a.Id,s1) && await Password(Address("a"),pw) && await TokenStatus(tokenA,Statuses.Valid),
        "request alone does not change password or revoke sessions/tokens");
    Check(!await Verify(recovery.Id,recovery.Secret,pw) && !await Reset(ma.Id,ma.Secret,other),
        "purpose substitution denied");
    Check(!await Reset(recovery.Id,new string('0',64),other) && (await Challenge(recovery.Id)).Attempts==1,
        "incorrect recovery secret consumes attempt");
    Check(!await Reset(recovery.Id,recovery.Secret,"abcdefg") && (await Challenge(recovery.Id)).ConsumedAt==null
        && await Password(Address("a"),pw) && await Active(a.Id,s1)
        && await AuthorizationStatus(authorizationA,Statuses.Valid),"weak password rolls back challenge/session changes");
    clock.Advance(AccountVerificationService.DeliveryCooldown+TimeSpan.FromSeconds(1));
    Check(await Recover(Address("a"))==RegistrationStatus.Accepted,"reissue recovery");
    var latest=mailbox.Get(Address("a"),IdentityChallengeKind.RecoverPassword);
    Check(!await Reset(recovery.Id,recovery.Secret,other) && (await Challenge(recovery.Id)).ConsumedAt.HasValue,
        "superseded recovery denied");
    // Fault after the Identity update and authorization revocation, on token DML.
    // Confirm the shared transaction rolls everything back, not just challenge consumption.
    revokeFault.Arm();
    var rolledBack=false;
    try { await Reset(latest.Id,latest.Secret,other); }
    catch(InvalidOperationException ex) when(ex.Message==FixtureRevocationFault.Message) { rolledBack=true; }
    Check(rolledBack && (await Challenge(latest.Id)).ConsumedAt==null
        && (await User(Address("a")))!.SecurityStamp==before.SecurityStamp
        && await Password(Address("a"),pw) && await Active(a.Id,s1)
        && await TokenStatus(tokenA,Statuses.Valid) && await AuthorizationStatus(authorizationA,Statuses.Valid)
        && mailbox.Notices(Address("a"))==0,"late token revocation fault rolls back password, proof, sessions and grant");
    var resets=await Task.WhenAll(Reset(latest.Id,latest.Secret,other),Reset(latest.Id,latest.Secret,other));
    var after=(await User(Address("a")))!;
    Check(resets.Count(x=>x)==1 && after.SecurityStamp!=before.SecurityStamp
        && await Password(Address("a"),other) && !await Password(Address("a"),pw)
        && (await Challenge(latest.Id)).ConsumedAt.HasValue && mailbox.Notices(Address("a"))==1,
        "eight digits accepted on reset without composition requirement; concurrent reset commits once; security stamp rotated; notice once");
    Check(!await Active(a.Id,s1) && !await Active(a.Id,s2) && !await Active(a.Id,authenticated!.Session.Id) && await Active(b.Id,s3)
        && await TokenStatus(tokenA,Statuses.Revoked) && await TokenStatus(refreshA,Statuses.Revoked)
        && await AuthorizationStatus(authorizationA,Statuses.Revoked)
        && await TokenStatus(tokenB,Statuses.Valid) && await AuthorizationStatus(authorizationB,Statuses.Valid)
        && await Password(Address("control"),pw),"reset revokes owned sessions, OIDC access/refresh/grant; other account unchanged");
    Check(!await Reset(latest.Id,latest.Secret,pw),"recovery replay rejected");
    Check(await With(sp=>sp.GetRequiredService<SessionLifecycleService>().CreateAsync(Principal(a.Id),
        before.SecurityStamp!,clientId,null)) is null,"stale pre-reset stamp cannot create session");
    Check(await Login(Address("a"),pw) is null && await Login(Address("a"),other) is not null,
        "old password denied after reset and new password accepted");
    Check(await Register(Address("race"),pw)==RegistrationStatus.Accepted,"login/reset race fixture");
    var raceMail=mailbox.Get(Address("race"));
    Check(await Verify(raceMail.Id,raceMail.Secret,pw) && await Recover(Address("race"))==RegistrationStatus.Accepted,
        "race account confirmed and recovery requested");
    var raceRecovery=mailbox.Get(Address("race"),IdentityChallengeKind.RecoverPassword);
    var resetting=Reset(raceRecovery.Id,raceRecovery.Secret,other);
    var loggingIn=Login(Address("race"),pw);
    await Task.WhenAll(resetting,loggingIn);
    var raceLogin=await loggingIn;
    Check(await resetting && (raceLogin is null || !await Active(raceLogin.UserId,raceLogin.Session.Id))
        && await Login(Address("race"),pw) is null && await Login(Address("race"),other) is not null,
        "concurrent reset and old-password login leave no surviving stale session");
    Check(await Recover(Address("control"))==RegistrationStatus.Accepted,"expiry fixture recovery");
    var expire=mailbox.Get(Address("control"),IdentityChallengeKind.RecoverPassword);
    clock.Advance(AccountVerificationService.RecoveryLifetime+TimeSpan.FromSeconds(1));
    Check(!await Reset(expire.Id,expire.Secret,other) && await Password(Address("control"),pw),
        "expired recovery rejected");
    Check(await Recover(Address("control"))==RegistrationStatus.Accepted,"attempt fixture recovery");
    var attempts=mailbox.Get(Address("control"),IdentityChallengeKind.RecoverPassword);
    var guesses=await Task.WhenAll(Enumerable.Range(0,AccountVerificationService.MaxAttempts)
        .Select(_=>Reset(attempts.Id,new string('1',64),other)));
    Check(guesses.All(x=>!x) && (await Challenge(attempts.Id)).Attempts==AccountVerificationService.MaxAttempts
        && !await Reset(attempts.Id,attempts.Secret,other),"concurrent invalid recovery attempts enforced");
    // Delivery failure must not expose existence; bounded resend can recover after cooldown.
    mailbox.FailNext();
    Check(await Register(Address("delivery"),pw)==RegistrationStatus.Accepted
        && mailbox.Deliveries(Address("delivery"),IdentityChallengeKind.VerifyEmail)==0,
        "sanitized delivery failure returns accepted");
    clock.Advance(AccountVerificationService.DeliveryCooldown+TimeSpan.FromSeconds(1));
    Check(await Resend(Address("delivery"))==RegistrationStatus.Accepted
        && mailbox.Deliveries(Address("delivery"),IdentityChallengeKind.VerifyEmail)==1,
        "bounded resend after failed delivery");
    Console.WriteLine("PASS isolated verification, resend, recovery and credential sessions; no HTTP endpoints or external email.");

}
finally
{
    await With(async sp =>
    {
        var db = sp.GetRequiredService<AppDbContext>();
        if (applicationId is not null)
        {
            var apps=sp.GetRequiredService<IOpenIddictApplicationManager>();
            var app=await apps.FindByIdAsync(applicationId);
            if(app is not null) await apps.DeleteAsync(app);
        }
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
    private readonly ConcurrentDictionary<string,ConcurrentQueue<Message>> messages = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string,int> notices = new(StringComparer.OrdinalIgnoreCase);
    private int failNext;
    public void FailNext()=>Interlocked.Exchange(ref failNext,1);
    private static string Key(string email,IdentityChallengeKind kind)=>email+"|"+kind;
    public int Count => messages.Values.Sum(q=>q.Count);
    public Message Get(string email,IdentityChallengeKind kind=IdentityChallengeKind.VerifyEmail)
        => messages[Key(email,kind)].Last();
    public int Deliveries(string email,IdentityChallengeKind kind)
        => messages.TryGetValue(Key(email,kind),out var q)?q.Count:0;
    public bool HasExactlyOne(string email) => Deliveries(email,IdentityChallengeKind.VerifyEmail)==1;
    public int Notices(string email)=>notices.TryGetValue(email,out var count)?count:0;
    public Task DeliverAsync(string recipient,IdentityChallengeKind purpose,Guid challengeId,string secret,
        DateTimeOffset expiresAt,CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if(!recipient.EndsWith("@example.invalid",StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Fixture mailbox rejected non-synthetic delivery.");
        if(Interlocked.Exchange(ref failNext,0)==1) throw new AccountMailboxUnavailableException();
        messages.GetOrAdd(Key(recipient,purpose),_=>new()).Enqueue(new Message(challengeId,secret));
        return Task.CompletedTask;
    }
    public Task NotifyPasswordChangedAsync(string recipient,CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if(!recipient.EndsWith("@example.invalid",StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Fixture mailbox rejected non-synthetic delivery.");
        notices.AddOrUpdate(recipient,1,(_,n)=>n+1);
        return Task.CompletedTask;
    }
}

sealed class FixtureRevocationFault : DbCommandInterceptor
{
    public const string Message="CI-only simulated token revocation failure.";
    private int armed;
    public void Arm()=>Interlocked.Exchange(ref armed,1);
    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(DbCommand command,
        CommandEventData eventData,InterceptionResult<int> result,CancellationToken cancellationToken=default)
    {
        if(command.CommandText.Contains("UPDATE",StringComparison.OrdinalIgnoreCase)
            && command.CommandText.Contains("\"OpenIddictTokens\"",StringComparison.Ordinal)
            && Interlocked.Exchange(ref armed,0)==1) throw new InvalidOperationException(Message);
        return base.NonQueryExecutingAsync(command,eventData,result,cancellationToken);
    }
}

sealed class FixtureSandboxHandler : HttpMessageHandler
{
    public int Calls { get; private set; }
    public string? Uri { get; private set; }
    public string? Auth { get; private set; }
    public string? Body { get; private set; }
    public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        Calls++;
        Uri = request.RequestUri?.AbsoluteUri;
        Auth = request.Headers.Authorization?.ToString();
        Body = await request.Content!.ReadAsStringAsync(ct);
        return new HttpResponseMessage(Status) { Content = new StringContent("{\"success\":true}") };
    }
}
