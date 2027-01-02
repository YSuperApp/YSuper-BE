using System.Security.Claims;
using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using OpenIddict.Validation.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;
using YSuper_BE.Data;
using YSuper_BE.Modules.Users;

namespace YSuper_BE.Modules.Identity;

// Separate opt-in below discovery; injection of an approved isolated mailbox is mandatory.
// No client or role is auto-provisioned. No secrets, callback or client inferred from headers/JSON.
public sealed record IdentityHttpOptions(Uri Issuer,string ClientId,Uri Redirect,IReadOnlyList<string> TestEmails, bool DurableMailbox = false, MailtrapSandboxOptions? SandboxMailbox = null)
{
    public static IdentityHttpOptions? Load(IConfiguration configuration,Uri issuer)
    {
        var section=configuration.GetSection("IdentityServer:UserFlows");
        if(!section.GetValue<bool>("Enabled")) return null;
        var client=section["ClientId"];
        var callback=section["RedirectUri"];
        if(string.IsNullOrWhiteSpace(client) || client.Length>128 ||
            !client.All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '_') ||
            !Uri.TryCreate(callback,UriKind.Absolute,out var redirect) || redirect.Scheme!="https" ||
            redirect.UserInfo.Length!=0 || redirect.Fragment.Length!=0 || redirect.Query.Length!=0 ||
            redirect.AbsolutePath=="/" || redirect.AbsoluteUri!=callback)
            throw new InvalidOperationException("Identity user flows require one explicit canonical HTTPS client callback.");
        var emails=section.GetSection("TestEmails").Get<string[]>() ?? [];
        if(emails.Length is <2 or >10 || emails.Distinct(StringComparer.OrdinalIgnoreCase).Count()!=emails.Length ||
            emails.Any(e=>string.IsNullOrEmpty(e)||e.Length>254||e!=e.Trim()||
                !e.EndsWith("@example.invalid",StringComparison.OrdinalIgnoreCase)||!new EmailAddressAttribute().IsValid(e)))
            throw new InvalidOperationException("DEV user flows require 2–10 explicitly allowlisted synthetic test email addresses.");
        var mode=section["MailboxMode"];
        if (mode is not (null or "DurableDev" or "MailtrapSandbox"))
            throw new InvalidOperationException("Unknown DEV mailbox mode.");
        MailtrapSandboxOptions? sandbox = null;
        if (mode == "MailtrapSandbox")
        {
            var automatedTestEmails = emails.ToHashSet(StringComparer.OrdinalIgnoreCase);
            automatedTestEmails.Remove("tan@example.invalid");
            if (issuer.AbsoluteUri != "https://ysuper-be-dev.onrender.com/" ||
                client != "ysuper-web-dev" || redirect.AbsoluteUri != "https://ysuper-fe-dev.vercel.app/api/auth-callback" ||
                !automatedTestEmails.SetEquals(["phase2-a@example.invalid", "phase2-b@example.invalid"]))
                throw new InvalidOperationException("Sandbox is limited to exact YSuper DEV synthetic account flows.");
            sandbox = new MailtrapSandboxOptions(section.GetValue<long>("Sandbox:Id"), section["Sandbox:ApiToken"] ?? "");
        }
        return new(issuer,client,redirect,Array.AsReadOnly(emails),mode=="DurableDev",sandbox);
    }
}

public static class IdentityHttpHost
{
    private const string Cookie="ysuper-interaction";
    private const string Device="__Host-ysuper-device";
    private const string Bearer="ysuper-bound-user";
    private const string Server=OpenIddictServerAspNetCoreDefaults.AuthenticationScheme;
    private const string Validation=OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;

    public static void Register(IServiceCollection services,IdentityHttpOptions settings)
    {
        if (settings.DurableMailbox)
        {
            if (services.Any(x=>x.ServiceType==typeof(IAccountVerificationMailbox)))
                throw new InvalidOperationException("Conflicting mailbox adapter.");
            services.AddScoped<IAccountVerificationMailbox,DurableDevMailbox>();
        }
        if (settings.SandboxMailbox is not null)
        {
            if (services.Any(x=>x.ServiceType==typeof(IAccountVerificationMailbox)))
                throw new InvalidOperationException("Conflicting mailbox adapter.");
            // Dedicated HttpClient; disable redirects and do not use request logging/telemetry for proofs.
            services.AddSingleton<IAccountVerificationMailbox>(sp => new MailtrapSandboxMailbox(
                new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) {
                    Timeout = TimeSpan.FromSeconds(8), MaxResponseContentBufferSize = 64 * 1024
                }, settings, sp.GetRequiredService<TimeProvider>()));
        }
        if(!services.Any(x=>x.ServiceType==typeof(IAccountVerificationMailbox)))
            throw new InvalidOperationException("User flows require an explicitly registered reviewed isolated mailbox adapter.");
        services.AddSingleton(settings);
        new IdentityBuilder(typeof(ApplicationUser),services).AddDefaultTokenProviders();
        services.AddSingleton<CredentialDummyHash>();
        services.AddScoped<CredentialLoginService>();
        services.AddScoped<AccountVerificationService>();
        services.AddScoped<SessionTokenBindingService>();
        services.AddScoped<IdentityAccessPolicy>();
        services.AddScoped<IdentitySecurityAudit>();
        services.AddSingleton(LoginThrottlePolicy.DevCandidate);
        services.AddSingleton<LoginAttemptLimiter>();
        services.AddSingleton<LoginDeviceProof>();
        services.AddSingleton<ConsentProof>();
        services.AddSingleton<WebSessionRevocationProof>();
        services.AddAntiforgery(o=>{
            o.HeaderName="X-CSRF-TOKEN"; o.Cookie.Name="__Host-ysuper-antiforgery";
            o.Cookie.Path="/"; o.Cookie.SecurePolicy=CookieSecurePolicy.Always;
            o.Cookie.SameSite=SameSiteMode.Strict; o.Cookie.HttpOnly=true;
        });
        services.AddAuthentication().AddCookie(Cookie,o=>{
            o.Cookie.Name="__Host-ysuper-interaction"; o.Cookie.Path="/";
            o.Cookie.SecurePolicy=CookieSecurePolicy.Always; o.Cookie.HttpOnly=true;
            o.Cookie.SameSite=SameSiteMode.Lax; o.ExpireTimeSpan=TimeSpan.FromMinutes(15);
            o.SlidingExpiration=false;
            o.Events.OnRedirectToLogin=c=>{c.Response.StatusCode=401;return Task.CompletedTask;};
            o.Events.OnRedirectToAccessDenied=c=>{c.Response.StatusCode=403;return Task.CompletedTask;};
        });
        services.AddAuthorization(o=>o.AddPolicy(Bearer,p=>{
            p.AddAuthenticationSchemes(Validation); p.RequireAuthenticatedUser();
        }));
    }

    // Applies before authentication and body binding, including errors. No CORS credentials.
    public static bool IsFlowPath(PathString path) =>
        path.StartsWithSegments("/identity",StringComparison.OrdinalIgnoreCase) ||
        path.StartsWithSegments("/connect",StringComparison.OrdinalIgnoreCase) ||
        path.StartsWithSegments("/api/v1/me",StringComparison.OrdinalIgnoreCase);
    public static void Boundary(HttpContext http)
    {
        http.Response.Headers.CacheControl="no-store";
        http.Response.Headers.Pragma="no-cache";
        http.Response.Headers["Referrer-Policy"]="no-referrer";
        http.Response.Headers["X-Content-Type-Options"]="nosniff";
        var limit=http.Features.Get<IHttpMaxRequestBodySizeFeature>();
        if(limit is {IsReadOnly:false}) limit.MaxRequestBodySize=16*1024;
    }
    private static bool SameOrigin(HttpContext http,IdentityHttpOptions config) =>
        http.Request.Headers.TryGetValue("Origin",out var origin) && origin.Count==1 &&
        origin[0]==config.Issuer.GetLeftPart(UriPartial.Authority);
    private static async Task<IResult?> Guard(HttpContext http,IAntiforgery anti,IdentityHttpOptions config,
        LoginAttemptLimiter limiter,LoginDeviceProof devices,string? account)
    {
        if(!SameOrigin(http,config) || !await anti.IsRequestValidAsync(http)) return Results.BadRequest();
        var device=devices.Read(http.Request.Cookies[Device]);
        if(!limiter.TryAcquire(http.Connection.RemoteIpAddress,device??Guid.Empty,account))
        {http.Response.Headers["Retry-After"]="60";return Results.StatusCode(429);}
        return null;
    }
    private static string? Normalize(ILookupNormalizer normalizer,string? email) =>
        email?.Trim() is string trimmed && trimmed.Length is >0 and <=254 ? normalizer.NormalizeEmail(trimmed) : null;

    private static bool Allowed(IdentityHttpOptions config,string? email) =>
        config.TestEmails.Contains(email?.Trim(),StringComparer.OrdinalIgnoreCase);
    private static async Task<bool> AllowedChallenge(AppDbContext db,IdentityHttpOptions config,Guid challengeId,CancellationToken ct)
    {
        var email=await (from challenge in db.IdentityChallenges.AsNoTracking()
                         join user in db.Users.AsNoTracking() on challenge.UserId equals user.Id
                         where challenge.Id==challengeId select user.Email).SingleOrDefaultAsync(ct);
        return Allowed(config,email);
    }
    private static async Task<bool> AllowedPrincipal(AppDbContext db,IdentityHttpOptions config,ClaimsPrincipal principal,CancellationToken ct)
    {
        var id=AuthenticatedSubject.Read(principal);
        if(id is null)return false;
        var email=await db.Users.AsNoTracking().Where(u=>u.Id==id.Value).Select(u=>u.Email).SingleOrDefaultAsync(ct);
        return Allowed(config,email);
    }
    public static void Map(WebApplication app,IdentityHttpOptions settings)
    {
        app.MapGet("/identity/interaction.js",IdentityInteractionPage.Script);
        app.MapGet("/identity/account",(HttpContext http)=>IdentityInteractionPage.Account(http,settings.Redirect));
        app.MapGet("/identity/account.js",IdentityInteractionPage.AccountScript);
        app.MapGet("/identity/interaction.css",IdentityInteractionPage.Style);
        app.MapGet("/identity/csrf",(HttpContext http,IAntiforgery anti,LoginDeviceProof devices)=>{
            if(devices.Read(http.Request.Cookies[Device]) is null)
                http.Response.Cookies.Append(Device,devices.Issue(),new CookieOptions{
                    Secure=true,HttpOnly=true,SameSite=SameSiteMode.Strict,Path="/",MaxAge=TimeSpan.FromDays(1)});
            return Results.Ok(new{csrf=anti.GetAndStoreTokens(http).RequestToken});
        });
        app.MapPost("/identity/register",async (HttpContext http,Registration input,IAntiforgery anti,
            LoginAttemptLimiter limiter,LoginDeviceProof devices,ILookupNormalizer normalizer,
            AccountVerificationService accounts)=>{
            var denied=await Guard(http,anti,settings,limiter,devices,Normalize(normalizer,input.Email));
            if(denied is not null) return denied;
            if(!Allowed(settings,input.Email))return Results.BadRequest();
            // All registrations assign only the pre-provisioned Customer role within the user transaction.
            return await accounts.RegisterCustomerAsync(input.Email,input.Password,input.DisplayName,http.RequestAborted)==RegistrationStatus.Accepted
                ?Results.Accepted():Results.BadRequest();
        });
        app.MapPost("/identity/resend",async (HttpContext http,Address input,IAntiforgery anti,
            LoginAttemptLimiter limiter,LoginDeviceProof devices,ILookupNormalizer normalizer,AccountVerificationService accounts)=>{
            var denied=await Guard(http,anti,settings,limiter,devices,Normalize(normalizer,input.Email));
            if(denied is not null) return denied;
            if(Allowed(settings,input.Email)) await accounts.ResendVerificationAsync(input.Email,http.RequestAborted);return Results.Accepted();
        });
        app.MapPost("/identity/recovery",async (HttpContext http,Address input,IAntiforgery anti,
            LoginAttemptLimiter limiter,LoginDeviceProof devices,ILookupNormalizer normalizer,AccountVerificationService accounts)=>{
            var denied=await Guard(http,anti,settings,limiter,devices,Normalize(normalizer,input.Email));
            if(denied is not null) return denied;
            if(Allowed(settings,input.Email)) await accounts.RequestRecoveryAsync(input.Email,http.RequestAborted);return Results.Accepted();
        });
        app.MapPost("/identity/verify",async (HttpContext http,Challenge input,IAntiforgery anti,
            LoginAttemptLimiter limiter,LoginDeviceProof devices,AccountVerificationService accounts,AppDbContext db)=>{
            var denied=await Guard(http,anti,settings,limiter,devices,"challenge:"+input.ChallengeId.ToString("D"));
            if(denied is not null) return denied;
            if(!await AllowedChallenge(db,settings,input.ChallengeId,http.RequestAborted))return Results.BadRequest();
            return await accounts.VerifyAsync(input.ChallengeId,input.Secret,input.Password,http.RequestAborted)
                ? Results.NoContent():Results.BadRequest();
        });
        app.MapPost("/identity/reset",async (HttpContext http,Challenge input,IAntiforgery anti,
            LoginAttemptLimiter limiter,LoginDeviceProof devices,AccountVerificationService accounts,AppDbContext db)=>{
            var denied=await Guard(http,anti,settings,limiter,devices,"challenge:"+input.ChallengeId.ToString("D"));
            if(denied is not null) return denied;
            if(!await AllowedChallenge(db,settings,input.ChallengeId,http.RequestAborted))return Results.BadRequest();
            return await accounts.ResetPasswordAsync(input.ChallengeId,input.Secret,input.Password,http.RequestAborted)
                ? Results.NoContent():Results.BadRequest();
        });
        app.MapPost("/identity/login",async (HttpContext http,Login input,IAntiforgery anti,
            LoginAttemptLimiter limiter,LoginDeviceProof devices,ILookupNormalizer normalizer,
            CredentialLoginService credentials,SessionTokenBindingService binding,IdentityAccessPolicy access,IdentitySecurityAudit audit)=>{
            var denied=await Guard(http,anti,settings,limiter,devices,Normalize(normalizer,input.Email));
            if(denied is not null){audit.Record(SecurityEvent.Login,SecurityOutcome.Rejected);return denied;}
            if(!Allowed(settings,input.Email))
            {audit.Record(SecurityEvent.Login,SecurityOutcome.Rejected);return Results.Unauthorized();}
            var credential=await credentials.LoginAsync(input.Email,input.Password,settings.ClientId,null,http.RequestAborted);
            var principal=credential is null?null:await binding.FromCredentialAsync(credential,http.RequestAborted);
            if(principal is null || await access.RoleAsync(principal,http.RequestAborted) is null)
            {audit.Record(SecurityEvent.Login,SecurityOutcome.Rejected);return Results.Unauthorized();}
            await http.SignInAsync(Cookie,principal,new AuthenticationProperties{IsPersistent=false});
            audit.Record(SecurityEvent.Login,SecurityOutcome.Allowed);return Results.NoContent();
        });
        app.MapMethods("/connect/authorize",new[]{"GET","POST"},async (HttpContext http,AppDbContext db,
            SessionTokenBindingService binding,IdentityAccessPolicy access,IAntiforgery anti,
            ConsentProof consent,IdentitySecurityAudit audit)=>{
            var oidc=http.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("Validated request required.");
            if(oidc.ClientId!=settings.ClientId || oidc.RedirectUri!=settings.Redirect.AbsoluteUri ||
                oidc.CodeChallengeMethod!="S256" || oidc.ResponseType!="code" ||
                (oidc.ResponseMode is not null && oidc.ResponseMode!="query") ||
                string.IsNullOrEmpty(oidc.State) || string.IsNullOrEmpty(oidc.Nonce) ||
                !oidc.GetScopes().Contains(Scopes.OpenId))
            {await Reject(http,Errors.InvalidRequest);return;}
            var auth=await http.AuthenticateAsync(Cookie);
            if(!auth.Succeeded || auth.Principal is null)
            {
                if(HttpMethods.IsGet(http.Request.Method) && IdentityInteractionPage.WantsHtml(http))
                    await IdentityInteractionPage.Login(http).ExecuteAsync(http);
                else http.Response.StatusCode=401;
                return;
            }
            http.User=auth.Principal;
            if(!await AllowedPrincipal(db,settings,auth.Principal,http.RequestAborted)){await Reject(http,Errors.AccessDenied);return;}
            if(HttpMethods.IsGet(http.Request.Method))
            {
                var bound=await binding.ValidateAsync(auth.Principal,settings.ClientId,false,http.RequestAborted);
                // A credential-created interaction session has exactly one grant. Browser re-entry
                // after completion/failed exchange must explicitly authenticate again, never reuse it.
                if(bound is null || (bound.AuthorizationId is not null && IdentityInteractionPage.WantsHtml(http)))
                {
                    if(IdentityInteractionPage.WantsHtml(http))
                    {
                        await http.SignOutAsync(Cookie);
                        await IdentityInteractionPage.Login(http).ExecuteAsync(http);
                    }
                    else await Reject(http,Errors.AccessDenied);
                    return;
                }
                if(!await access.CanIssueAsync(auth.Principal,oidc.GetScopes(),http.RequestAborted))
                {await Reject(http,Errors.AccessDenied);return;}
                var csrf=anti.GetAndStoreTokens(http).RequestToken;
                var proof=consent.Issue(oidc,auth.Principal);
                if(IdentityInteractionPage.WantsHtml(http))
                    await IdentityInteractionPage.Consent(http,oidc,csrf!,proof).ExecuteAsync(http);
                else await Results.Ok(new{csrf,consent=proof,client=settings.ClientId,
                    scopes=oidc.GetScopes()}).ExecuteAsync(http);
                return;
            }
            if(!SameOrigin(http,settings) || !await anti.IsRequestValidAsync(http) || !http.Request.HasFormContentType)
            {audit.Record(SecurityEvent.Consent,SecurityOutcome.Invalid);await Reject(http,Errors.InvalidRequest);return;}
            var form=await http.Request.ReadFormAsync(http.RequestAborted);
            var header=http.Request.Headers["X-YSUPER-CONSENT"];
            var formProof=form[IdentityInteractionPage.ProofField];
            var decision=form[IdentityInteractionPage.DecisionField];
            // Existing JSON/API clients use one header; browser uses one form proof + explicit choice.
            var native=header.Count==0 && formProof.Count==1 && decision.Count==1 &&
                (decision[0]=="approve" || decision[0]=="deny");
            var api=header.Count==1 && formProof.Count==0 && decision.Count==0;
            if((!native&&!api) || !consent.Matches(native?formProof[0]:header[0],oidc,auth.Principal))
            {audit.Record(SecurityEvent.Consent,SecurityOutcome.Invalid);await Reject(http,Errors.InvalidRequest);return;}
            if(native && decision[0]=="deny")
            {audit.Record(SecurityEvent.Consent,SecurityOutcome.Rejected);await Reject(http,Errors.AccessDenied);return;}
            await using var tx=await db.Database.BeginTransactionAsync(http.RequestAborted);
            if(await binding.LockAndValidateAsync(auth.Principal,settings.ClientId,false,http.RequestAborted) is null ||
                !await access.CanIssueAsync(auth.Principal,oidc.GetScopes(),http.RequestAborted))
            {await Reject(http,Errors.AccessDenied);return;}
            var principal=await binding.BindNewGrantAsync(auth.Principal,settings.ClientId,oidc.GetScopes(),http.RequestAborted);
            if(principal is null){await Reject(http,Errors.AccessDenied);return;}
            var committed=await SignInAndCommit(http,principal,tx);
            audit.Record(SecurityEvent.Consent,committed?SecurityOutcome.Allowed:SecurityOutcome.Rejected);
        });
        app.MapPost("/connect/token",async (HttpContext http,AppDbContext db,
            SessionTokenBindingService binding,IdentityAccessPolicy access,IdentitySecurityAudit audit)=>{
            var oidc=http.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("Validated request required.");
            if(oidc.ClientId!=settings.ClientId || (!oidc.IsAuthorizationCodeGrantType()&&!oidc.IsRefreshTokenGrantType()))
            {await Reject(http,Errors.InvalidGrant);return;}
            var auth=await http.AuthenticateAsync(Server);
            if(!auth.Succeeded || auth.Principal is null){await Reject(http,Errors.InvalidGrant);return;}
            await using var tx=await db.Database.BeginTransactionAsync(http.RequestAborted);
            var bound=await binding.LockAndValidateAsync(auth.Principal,oidc.ClientId,true,http.RequestAborted);
            if(bound is null || !await AllowedPrincipal(db,settings,auth.Principal,http.RequestAborted) || !await access.CanIssueAsync(auth.Principal,auth.Principal.GetScopes(),http.RequestAborted))
            {await Reject(http,Errors.InvalidGrant);return;}
            var remaining=bound.ExpiresAt-DateTimeOffset.UtcNow-TimeSpan.FromSeconds(2);
            if(remaining<=TimeSpan.Zero){await Reject(http,Errors.InvalidGrant);return;}
            auth.Principal.SetAccessTokenLifetime(Min(remaining,IdentityRuntime.AccessLifetime));
            auth.Principal.SetIdentityTokenLifetime(Min(remaining,IdentityRuntime.AccessLifetime));
            auth.Principal.SetRefreshTokenLifetime(Min(remaining,IdentityRuntime.RefreshLifetime));
            var committed=await SignInAndCommit(http,auth.Principal,tx);audit.Record(SecurityEvent.TokenIssue,committed?SecurityOutcome.Allowed:SecurityOutcome.Rejected);
        });
        app.MapGet("/api/v1/me",async (HttpContext http,AppDbContext db,SessionTokenBindingService binding,ProfileService profiles,
            IdentityAccessPolicy access,IdentitySecurityAudit audit)=>{
            var bound=await binding.ValidateAsync(http.User,null,true,http.RequestAborted);
            if(bound is null || !await AllowedPrincipal(db,settings,http.User,http.RequestAborted)) return Results.Unauthorized();
            if(!await access.AllowsAsync(http.User,IdentityAccessPolicy.ReadProfile,http.RequestAborted))return Results.StatusCode(403);
            var profile=await profiles.GetAsync(http.User,http.RequestAborted);
            if(profile is null)return Results.Unauthorized();
            audit.Record(SecurityEvent.ProfileRead,SecurityOutcome.Allowed);
            return Results.Ok(new{subject=bound.UserId,session=bound.SessionId,profile.DisplayName,profile.Version});
        }).RequireAuthorization(Bearer);
        // Separate server-only capability; the public profile response remains unchanged.
        app.MapGet("/api/v1/me/web-session",async (HttpContext http,AppDbContext db,SessionTokenBindingService binding,
            IdentityAccessPolicy access,ProfileService profiles,WebSessionRevocationProof proof)=>{
            var bound=await binding.ValidateAsync(http.User,settings.ClientId,true,http.RequestAborted);
            if(bound is null || !await AllowedPrincipal(db,settings,http.User,http.RequestAborted))return Results.Unauthorized();
            if(!await access.AllowsAsync(http.User,IdentityAccessPolicy.ReadProfile,http.RequestAborted))return Results.StatusCode(403);
            var profile=await profiles.GetAsync(http.User,http.RequestAborted);
            if(profile is null)return Results.Unauthorized();
            var ticket=proof.Issue(http.User,bound);
            return Results.Ok(new{subject=bound.UserId,session=bound.SessionId,sessionExpiresAt=bound.ExpiresAt.ToUnixTimeSeconds(),
                revocationProof=ticket,profile.DisplayName,profile.Version});
        }).RequireAuthorization(Bearer);
        app.MapPost("/api/v1/me/revoke-web-session",async (HttpContext http,AppDbContext db,
            SessionTokenBindingService binding,WebSessionRevocationProof proof,IdentitySecurityAudit audit)=>{
            // An opaque, single-purpose logout proof is not a bearer/access token or login credential.
            // Accept only the server-to-server authorization header, never query, cookies, or body.
            var header=http.Request.Headers.Authorization;
            const string prefix="YSuper-Session-Revoke ";
            if(header.Count!=1 || header[0] is not string value || !value.StartsWith(prefix,StringComparison.Ordinal) ||
                http.Request.QueryString.HasValue || http.Request.Headers.ContainsKey("Origin") ||
                http.Request.Headers.ContainsKey("Cookie") || (http.Request.ContentLength??0)!=0 ||
                http.Request.Headers.ContainsKey("Transfer-Encoding"))return Results.Unauthorized();
            var principal=proof.Read(value[prefix.Length..]);
            if(principal is null || !await AllowedPrincipal(db,settings,principal,http.RequestAborted))return Results.Unauthorized();
            // The same account lock, stamp, session and authorization checks serialize refresh/logout.
            var revoked=await binding.LogoutAsync(principal,false,http.RequestAborted);
            audit.Record(SecurityEvent.Logout,revoked?SecurityOutcome.Allowed:SecurityOutcome.Rejected);
            return revoked?Results.NoContent():Results.Unauthorized();
        });
        app.MapPatch("/api/v1/me",async (HttpContext http,PatchProfile input,AppDbContext db,
            SessionTokenBindingService binding,ProfileService profiles,IdentityAccessPolicy access,IdentitySecurityAudit audit)=>{
            await using var tx=await db.Database.BeginTransactionAsync(http.RequestAborted);
            if(await binding.LockAndValidateAsync(http.User,null,true,http.RequestAborted) is null || !await AllowedPrincipal(db,settings,http.User,http.RequestAborted))return Results.Unauthorized();
            if(!await access.AllowsAsync(http.User,IdentityAccessPolicy.WriteProfile,http.RequestAborted))return Results.StatusCode(403);
            var updated=await profiles.UpdateDisplayNameAsync(http.User,input.DisplayName,input.Version,http.RequestAborted);
            if(updated.Status==ProfileWriteStatus.Updated){
                await tx.CommitAsync(http.RequestAborted);audit.Record(SecurityEvent.ProfileWrite,SecurityOutcome.Allowed);
                return Results.Ok(updated.Profile);
            }
            audit.Record(SecurityEvent.ProfileWrite,updated.Status==ProfileWriteStatus.NotFoundOrConflict?SecurityOutcome.Conflict:SecurityOutcome.Invalid);
            return updated.Status switch{ProfileWriteStatus.Invalid=>Results.BadRequest(),
                ProfileWriteStatus.NotFoundOrConflict=>Results.Conflict(),_=>Results.Unauthorized()};
        }).RequireAuthorization(Bearer);
        app.MapPost("/api/v1/me/logout",async (HttpContext http,AppDbContext db,SessionTokenBindingService binding,IdentitySecurityAudit audit)=>{
            if(!await AllowedPrincipal(db,settings,http.User,http.RequestAborted))return Results.Unauthorized();
            var revoked=await binding.LogoutAsync(http.User,false,http.RequestAborted);
            if(revoked) await http.SignOutAsync(Cookie);
            audit.Record(SecurityEvent.Logout,revoked?SecurityOutcome.Allowed:SecurityOutcome.Rejected);
            return revoked?Results.NoContent():Results.Unauthorized();
        }).RequireAuthorization(Bearer);
        app.MapPost("/api/v1/me/logout-all",async (HttpContext http,AppDbContext db,SessionTokenBindingService binding,IdentitySecurityAudit audit)=>{
            if(!await AllowedPrincipal(db,settings,http.User,http.RequestAborted))return Results.Unauthorized();
            var revoked=await binding.LogoutAsync(http.User,true,http.RequestAborted);
            if(revoked) await http.SignOutAsync(Cookie);
            audit.Record(SecurityEvent.Logout,revoked?SecurityOutcome.Allowed:SecurityOutcome.Rejected);
            return revoked?Results.NoContent():Results.Unauthorized();
        }).RequireAuthorization(Bearer);
    }

    private static TimeSpan Min(TimeSpan a,TimeSpan b)=>a<b?a:b;
    private static Task Reject(HttpContext http,string error)=>http.ForbidAsync(Server,new AuthenticationProperties(
        new Dictionary<string,string?>{[OpenIddictServerAspNetCoreConstants.Properties.Error]=error}));

    // No code/token response bytes reach the transport until a successful commit. For an
    // uncertain commit the client must restart authorization (never blindly replay). No exception contents.
    private static async Task<bool> SignInAndCommit(HttpContext http,ClaimsPrincipal principal,IDbContextTransaction tx)
    {
        var original=http.Response.Body;
        await using var buffer=new MemoryStream();
        http.Response.Body=buffer;
        try{await http.SignInAsync(Server,principal);await tx.CommitAsync(http.RequestAborted);}
        catch
        {
            http.Response.Body=original;
            if(http.Response.HasStarted){http.Abort();return false;}
            http.Response.Clear();Boundary(http);http.Response.StatusCode=503;return false;
        }
        finally{http.Response.Body=original;}
        buffer.Position=0;await buffer.CopyToAsync(original,http.RequestAborted);return true;
    }

    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record Registration(string? Email,string? Password,string? DisplayName);
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record Address(string? Email);
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record Challenge(Guid ChallengeId,string? Secret,string? Password);
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record Login(string? Email,string? Password);
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    public sealed record PatchProfile(string? DisplayName,Guid Version);
}

// Anti-forgery protects the sender, this protected short-lived proof also binds the
// exact protocol request and interaction session. Scope/redirect/state/nonce substitution is denied.
public sealed class ConsentProof(IDataProtectionProvider provider)
{
    private ITimeLimitedDataProtector Protector=>provider.CreateProtector("YSuper.ConsentRequest.v1").ToTimeLimitedDataProtector();
    private static string Fingerprint(OpenIddictRequest request,ClaimsPrincipal principal)=>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new[]{
            AuthenticatedSubject.Read(principal)?.ToString("D"),principal.FindFirstValue(SessionTokenBindingService.SessionClaim),
            request.ClientId,request.RedirectUri,request.ResponseType,request.ResponseMode,request.Scope,
            request.State,request.Nonce,request.CodeChallenge,request.CodeChallengeMethod}))));
    public string Issue(OpenIddictRequest request,ClaimsPrincipal principal)=>
        Protector.Protect(Fingerprint(request,principal),TimeSpan.FromMinutes(5));
    public bool Matches(string? value,OpenIddictRequest request,ClaimsPrincipal principal)
    {
        if(string.IsNullOrEmpty(value)||value.Length>2048)return false;
        try{return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(Protector.Unprotect(value)),
            Encoding.UTF8.GetBytes(Fingerprint(request,principal)));}
        catch(CryptographicException){return false;}
        catch(FormatException){return false;}
    }
}



// Time-limited DP-protected exact family revocation proof. Never authenticates any other route.
// No token payload, account identifiers or proof are logged. Purpose is isolated from all other DP data.
public sealed class WebSessionRevocationProof(IDataProtectionProvider provider,IdentityHttpOptions settings)
{
    private ITimeLimitedDataProtector Protector=>provider.CreateProtector("YSuper.WebSession.Revoke.v1",
        settings.Issuer.AbsoluteUri,settings.ClientId).ToTimeLimitedDataProtector();
    private sealed record Payload(Guid UserId,Guid SessionId,string ClientId,string GrantId,string StampHash);
    public string Issue(ClaimsPrincipal principal,BoundSession bound)
    {
        var stamp=principal.FindFirstValue(SessionTokenBindingService.StampClaim);
        if(bound.ClientId!=settings.ClientId || string.IsNullOrEmpty(bound.AuthorizationId) || string.IsNullOrEmpty(stamp) ||
            bound.ExpiresAt<=DateTimeOffset.UtcNow)throw new InvalidOperationException("Invalid web-session binding.");
        return Protector.Protect(JsonSerializer.Serialize(new Payload(bound.UserId,bound.SessionId,
            bound.ClientId,bound.AuthorizationId,stamp)),bound.ExpiresAt);
    }
    public ClaimsPrincipal? Read(string value)
    {
        if(value.Length is <32 or >4096 || value.Any(c=>!char.IsAsciiLetterOrDigit(c)&&c!='-'&&c!='_'))return null;
        try
        {
            var payload=JsonSerializer.Deserialize<Payload>(Protector.Unprotect(value));
            if(payload is null || payload.UserId==Guid.Empty || payload.SessionId==Guid.Empty ||
                payload.ClientId!=settings.ClientId || string.IsNullOrEmpty(payload.GrantId) ||
                payload.GrantId.Length>128 || payload.StampHash is null || payload.StampHash.Length!=64)return null;
            var identity=new ClaimsIdentity("ysuper-revocation-proof");
            identity.AddClaim(new(Claims.Subject,payload.UserId.ToString("D")));
            identity.AddClaim(new(SessionTokenBindingService.SessionClaim,payload.SessionId.ToString("D")));
            identity.AddClaim(new(SessionTokenBindingService.ClientClaim,payload.ClientId));
            identity.AddClaim(new(SessionTokenBindingService.StampClaim,payload.StampHash));
            var principal=new ClaimsPrincipal(identity);principal.SetAuthorizationId(payload.GrantId);
            return principal;
        }
        catch(CryptographicException){return null;}
        catch(FormatException){return null;}
        catch(JsonException){return null;}
    }
}
