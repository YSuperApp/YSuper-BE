using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using YSuper_BE.Data;
using YSuper_BE.Modules.Identity;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace YSuper_BE.Modules.MiniApps;

// Draft transport adapter; not registered or mounted. Mounting is a separate DEV release gate.
// Exact DEV service key is independent of BFF, provider tokens, signing, DB and Driver/Admin.
public sealed class DevMiniAppBridgeOptions : IDisposable
{
    internal byte[] Key {get;}
    internal IdentityHttpOptions Identity {get;}
    public DevMiniAppBridgeOptions(byte[] key,IdentityHttpOptions identity)
    {
        if(key.Length!=32 || identity.Issuer.AbsoluteUri!=DevSsoContract.Issuer ||
           identity.ClientId!="ysuper-web-dev" || identity.Redirect.AbsoluteUri!=DevSsoContract.HostOrigin+"/api/auth-callback")
            throw new InvalidOperationException("Exact DEV SSO configuration required.");
        Key=key.ToArray();Identity=identity;
    }
    public static DevMiniAppBridgeOptions? Load(IConfiguration config,bool verifiedDevEdge,IdentityHttpOptions? identity,bool webVaultReady)
    {
        var section=config.GetSection("MiniApps:YMoDev");
        if(!section.GetValue<bool>("Enabled"))return null;
        var raw=section["ServiceKey"];
        if(!verifiedDevEdge||!webVaultReady||identity is null||DevSsoGrantRepository.Digest(raw) is null||
           raw==config["IdentityServer:UserFlows:WebVault:ServiceKey"]||raw==config["IdentityServer:UserFlows:WebVault:EncryptionKey"])
            throw new InvalidOperationException("Exact DEV edge, identity, vault and independent SSO key required.");
        var bytes=Convert.FromBase64String(raw!.Replace('-','+').Replace('_','/')+"=");
        try{return new(bytes,identity);}finally{CryptographicOperations.ZeroMemory(bytes);}
    }
    public void Dispose()=>CryptographicOperations.ZeroMemory(Key);
}
public static class DevMiniAppBridge
{
    private const string Base="/api/mini-apps/ymo";
    // ASP.NET literal routing is case-insensitive and accepts a trailing slash.
    // Keep the D-012 paths canonical before authentication, including unknown slug denial.
    public static void UseCanonicalRoutes(WebApplication app)
    {
        app.Use(async (http,next) =>
        {
            if (http.Request.Path.StartsWithSegments("/api/mini-apps",StringComparison.OrdinalIgnoreCase) &&
                http.Request.Path.Value is not ("/api/mini-apps" or Base+"/launch" or Base+"/authorize" or
                    Base+"/exchange" or Base+"/introspect" or Base+"/revoke"))
            {
                http.Response.Headers.CacheControl="no-store";
                http.Response.StatusCode=404;
                return;
            }
            await next(http);
        });
    }

    private const string ServicePrefix="YSuper-YMo-Service ";
    private const string Host="ysuper-be-dev.onrender.com";
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web){MaxDepth=5};
    private sealed record AuthorizeInput(string? Client,string? Redirect,string? Method,string? Challenge,string? State,string? Nonce);
    private sealed record ExchangeInput(string? Code,string? Client,string? Redirect,string? Verifier,string? State,string? Nonce);
    private sealed record LeaseInput(string? Lease);
    private static bool Boundary(HttpContext http)
    {
        http.Response.Headers.CacheControl="no-store";
        if(!http.Request.IsHttps||http.Request.Host.Host!=Host||(http.Request.Host.Port??443)!=443||
            http.Request.QueryString.HasValue||http.Request.Headers.ContainsKey("Origin")||http.Request.Headers.ContainsKey("Cookie")||
            http.Request.ContentLength is null or <=0 or >4096||!http.Request.HasJsonContentType())return false;
        var feature=http.Features.Get<IHttpMaxRequestBodySizeFeature>();
        if(feature is {IsReadOnly:false})feature.MaxRequestBodySize=4096;
        return true;
    }
    private static bool Service(HttpContext http,DevMiniAppBridgeOptions settings)
    {
        var auth=http.Request.Headers.Authorization;
        if(auth.Count!=1||auth[0] is not string value||!value.StartsWith(ServicePrefix,StringComparison.Ordinal))return false;
        var raw=value[ServicePrefix.Length..];
        if(DevSsoGrantRepository.Digest(raw) is null)return false;
        var candidate=Convert.FromBase64String(raw.Replace('-','+').Replace('_','/')+"=");
        try{return CryptographicOperations.FixedTimeEquals(candidate,settings.Key);}
        finally{CryptographicOperations.ZeroMemory(candidate);}
    }
    private static async Task<HostSessionSnapshot?> CurrentAuthority(ClaimsPrincipal principal,BoundSession bound,
        DevMiniAppBridgeOptions settings,AppDbContext db,IdentityAccessPolicy access,IOpenIddictAuthorizationManager auths,
        IOpenIddictApplicationManager apps,CancellationToken ct)
    {
        if(bound.ClientId!=settings.Identity.ClientId||bound.ExpiresAt<=DateTimeOffset.UtcNow||
            string.IsNullOrEmpty(bound.AuthorizationId)||await access.RoleAsync(principal,ct)!=IdentityAccessPolicy.Customer)return null;
        var email=await db.Users.AsNoTracking().Where(u=>u.Id==bound.UserId).Select(u=>u.Email).SingleOrDefaultAsync(ct);
        if(!settings.Identity.TestEmails.Contains(email?.Trim(),StringComparer.OrdinalIgnoreCase))return null;
        var grant=await auths.FindByIdAsync(bound.AuthorizationId,ct);
        var app=await apps.FindByClientIdAsync(settings.Identity.ClientId,ct);
        if(grant is null||app is null||await auths.GetSubjectAsync(grant,ct)!=bound.UserId.ToString("D")||
           !await auths.HasStatusAsync(grant,Statuses.Valid,ct)||
           await auths.GetApplicationIdAsync(grant,ct)!=await apps.GetIdAsync(app,ct)||
           !(await auths.GetScopesAsync(grant,ct)).Contains(IdentityAccessPolicy.ReadProfile))return null;
        return new(DevSsoContract.Issuer,bound.UserId.ToString("D"),bound.SessionId.ToString("D"),"Customer",true,bound.ExpiresAt);
    }
    private static ClaimsPrincipal ParentPrincipal(ParentReference parent,string client)
    {
        // Only from persisted server-owned parent reference. No claim accepted from the YMo HTTP body.
        var id=new ClaimsIdentity("ysuper-miniapp-parent",Claims.Subject,Claims.Role);
        id.AddClaim(new(Claims.Subject,parent.UserId.ToString("D")));
        id.AddClaim(new(SessionTokenBindingService.SessionClaim,parent.SessionId.ToString("D")));
        id.AddClaim(new(SessionTokenBindingService.ClientClaim,client));
        id.AddClaim(new(SessionTokenBindingService.StampClaim,parent.StampHash));
        var principal=new ClaimsPrincipal(id);principal.SetAuthorizationId(parent.GrantId);return principal;
    }
    private static async Task<HostSessionSnapshot?> ValidateParent(StoredSsoGrant row,DevMiniAppBridgeOptions settings,
        AppDbContext db,SessionTokenBindingService binding,IdentityAccessPolicy access,IOpenIddictAuthorizationManager auths,
        IOpenIddictApplicationManager apps,CancellationToken ct)
    {
        var p=ParentPrincipal(row.Parent,settings.Identity.ClientId);
        var bound=await binding.LockAndValidateAsync(p,settings.Identity.ClientId,true,ct);
        return bound is null?null:await CurrentAuthority(p,bound,settings,db,access,auths,apps,ct);
    }
    private static IResult Inactive()=>Results.Json(new{active=false},statusCode:200);
    private static async Task<IResult> Safe(Func<Task<IResult>> work)
    {try{return await work();}catch(JsonException){return Results.BadRequest();}catch(BadHttpRequestException){return Results.BadRequest();}catch(Exception){return Results.StatusCode(503);}}
    public static void Map(WebApplication app,DevMiniAppBridgeOptions settings)
    {
        // Exact authenticated launch; generic catalog launch remains a fail-closed fallback.
        app.MapPost(Base+"/launch",(HttpContext http,AppDbContext db,SessionTokenBindingService binding,IdentityAccessPolicy access,
            IOpenIddictAuthorizationManager auths,IOpenIddictApplicationManager apps)=>Safe(async()=>{
            if(!Boundary(http))return Results.BadRequest();
            var input=await http.Request.ReadFromJsonAsync<JsonElement>(Json,http.RequestAborted);
            if(input.ValueKind!=JsonValueKind.Object||input.EnumerateObject().Any())return Results.BadRequest();
            var ct=http.RequestAborted;await using var tx=await db.Database.BeginTransactionAsync(ct);
            var bound=await binding.LockAndValidateAsync(http.User,settings.Identity.ClientId,true,ct);
            if(bound is null||!http.User.HasScope(IdentityAccessPolicy.ReadProfile))return Results.Unauthorized();
            var host=await CurrentAuthority(http.User,bound,settings,db,access,auths,apps,ct);
            if(host is null)return Results.Unauthorized();
            await tx.CommitAsync(ct);
            return Results.Ok(new{next="https://ymo-fe-user.vercel.app/api/superapp/start"});
        })).RequireAuthorization("ysuper-bound-user").WithMetadata(new Microsoft.AspNetCore.Cors.DisableCorsAttribute());
        app.MapPost(Base+"/authorize",(HttpContext http,AppDbContext db,SessionTokenBindingService binding,IdentityAccessPolicy access,
            IOpenIddictAuthorizationManager auths,IOpenIddictApplicationManager apps)=>Safe(async()=>{
            if(!Boundary(http))return Results.BadRequest();
            var input=await http.Request.ReadFromJsonAsync<AuthorizeInput>(Json,http.RequestAborted);
            if(input is null||!DevSsoContract.ValidRequest(input.Client,input.Redirect,input.Method,input.Challenge,input.State,input.Nonce))return Results.BadRequest();
            var ct=http.RequestAborted;await using var tx=await db.Database.BeginTransactionAsync(ct);
            var bound=await binding.LockAndValidateAsync(http.User,settings.Identity.ClientId,true,ct);
            if(bound is null||!http.User.HasScope(IdentityAccessPolicy.ReadProfile))return Results.Unauthorized();
            var host=await CurrentAuthority(http.User,bound,settings,db,access,auths,apps,ct);
            var stamp=http.User.FindFirstValue(SessionTokenBindingService.StampClaim);
            if(host is null||stamp is null||bound.AuthorizationId is null)return Results.Unauthorized();
            var raw=await new DevSsoGrantRepository(db).InsertCodeAsync(new(bound.UserId,bound.SessionId,bound.AuthorizationId,stamp),host,
                input.Client!,input.Redirect!,input.Method!,input.Challenge!,input.State!,input.Nonce!,DateTimeOffset.UtcNow,ct);
            if(raw is null)return Results.BadRequest();await tx.CommitAsync(ct);
            return Results.Ok(new{code=raw,state=input.State});
        })).RequireAuthorization("ysuper-bound-user").WithMetadata(new Microsoft.AspNetCore.Cors.DisableCorsAttribute());
        app.MapPost(Base+"/exchange",(HttpContext http,AppDbContext db,SessionTokenBindingService binding,IdentityAccessPolicy access,
            IOpenIddictAuthorizationManager auths,IOpenIddictApplicationManager apps)=>Safe(async()=>{
            if(!Boundary(http))return Results.BadRequest();if(!Service(http,settings))return Results.Unauthorized();
            var input=await http.Request.ReadFromJsonAsync<ExchangeInput>(Json,http.RequestAborted);
            if(input is null)return Results.BadRequest();var ct=http.RequestAborted;
            await using var tx=await db.Database.BeginTransactionAsync(ct);var store=new DevSsoGrantRepository(db);
            var row=await store.FindCodeAsync(input.Code,ct);if(row is null)return Results.BadRequest();
            var host=await ValidateParent(row,settings,db,binding,access,auths,apps,ct);
            var lease=await store.ConsumeCodeAsync(row,host,input.Client,input.Redirect,input.Verifier,input.State,input.Nonce,DateTimeOffset.UtcNow,true,ct);
            if(lease is null)return Results.BadRequest();await tx.CommitAsync(ct);
            return Results.Ok(new{accessToken=lease.Value.Raw,tokenType="Bearer",expiresAt=lease.Value.ExpiresAt,
                identity=new{issuer=DevSsoContract.Issuer,subject=row.Parent.UserId.ToString("D")}});
        })).WithMetadata(new Microsoft.AspNetCore.Cors.DisableCorsAttribute());
        app.MapPost(Base+"/introspect",(HttpContext http,AppDbContext db,SessionTokenBindingService binding,IdentityAccessPolicy access,
            IOpenIddictAuthorizationManager auths,IOpenIddictApplicationManager apps)=>Safe(async()=>{
            if(!Boundary(http))return Results.BadRequest();if(!Service(http,settings))return Results.Unauthorized();
            var input=await http.Request.ReadFromJsonAsync<LeaseInput>(Json,http.RequestAborted);
            if(input is null)return Inactive();var ct=http.RequestAborted;
            await using var tx=await db.Database.BeginTransactionAsync(ct);var store=new DevSsoGrantRepository(db);
            var row=await store.FindLeaseAsync(input.Lease,ct);if(row is null)return Inactive();
            var host=await ValidateParent(row,settings,db,binding,access,auths,apps,ct);
            // Re-read after the parent lock to avoid authorizing with a stale pre-revoke row.
            var latest=await store.FindLeaseAsync(input.Lease,ct);
            if(latest is null||latest.CodeDigest!=row.CodeDigest||!DevSsoGrantRepository.IsLeaseActive(latest,host,DateTimeOffset.UtcNow,true))return Inactive();
            await tx.CommitAsync(ct);
            return Results.Ok(new{active=true,iss=DevSsoContract.Issuer,sub=latest.Parent.UserId.ToString("D"),role="Customer",
                client=DevSsoContract.Client,aud=DevSsoContract.Audience,scope=DevSsoContract.Scope,expiresAt=latest.LeaseExpiresAt});
        })).WithMetadata(new Microsoft.AspNetCore.Cors.DisableCorsAttribute());
        app.MapPost(Base+"/revoke",(HttpContext http,AppDbContext db)=>Safe(async()=>{
            if(!Boundary(http))return Results.BadRequest();if(!Service(http,settings))return Results.Unauthorized();
            var input=await http.Request.ReadFromJsonAsync<LeaseInput>(Json,http.RequestAborted);
            if(input is null)return Results.NoContent();var ct=http.RequestAborted;
            await using var tx=await db.Database.BeginTransactionAsync(ct);var store=new DevSsoGrantRepository(db);
            var row=await store.FindLeaseAsync(input.Lease,ct);
            if(row is not null){await store.RevokeLeaseAsync(row,DateTimeOffset.UtcNow,ct);await tx.CommitAsync(ct);}
            return Results.NoContent();
        })).WithMetadata(new Microsoft.AspNetCore.Cors.DisableCorsAttribute());
    }
}
