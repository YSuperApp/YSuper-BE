using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using YSuper_BE.Data;
using YSuper_BE.Modules.Identity;

namespace YSuper_BE.Modules.Notifications;

// Independent, exact DEV-only machine credential; never a user token or reused BFF/SSO key.
public sealed class NotificationDevOptions : IDisposable
{
    private readonly byte[] key;
    internal IdentityHttpOptions Identity {get;}
    private NotificationDevOptions(byte[] key,IdentityHttpOptions identity){this.key=key;Identity=identity;}
    public static NotificationDevOptions? Load(IConfiguration c,bool exactEdge,IdentityHttpOptions? identity)
    {
        if(!c.GetValue<bool>("Notifications:Dev:Enabled"))return null;
        var raw=c["Notifications:Dev:ServiceKey"];
        if(!exactEdge||identity is null||identity.Issuer.AbsoluteUri!=TripNotification.DevIssuer||identity.ClientId!="ysuper-web-dev"||
            raw==c["MiniApps:YMoDev:ServiceKey"]||raw==c["IdentityServer:UserFlows:WebVault:ServiceKey"]||
            raw==c["IdentityServer:UserFlows:WebVault:EncryptionKey"]||Decode(raw) is not byte[] bytes)
            throw new InvalidOperationException("Independent exact DEV notification configuration required.");
        return new(bytes,identity);
    }
    private static byte[]? Decode(string? value)
    {
        if(value is not {Length:43}||!value.All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '_'))return null;
        try{var b=Convert.FromBase64String(value.Replace('-','+').Replace('_','/')+"=");
            return b.Length==32&&Convert.ToBase64String(b).TrimEnd('=').Replace('+','-').Replace('/','_')==value?b:null;}
        catch(FormatException){return null;}
    }
    public bool Accepts(string? header)
    {
        const string prefix="YSuper-Notification ";
        if(header is null||!header.StartsWith(prefix,StringComparison.Ordinal)||Decode(header[prefix.Length..]) is not byte[] candidate)return false;
        try{return CryptographicOperations.FixedTimeEquals(candidate,key);}
        finally{CryptographicOperations.ZeroMemory(candidate);}
    }
    public void Dispose()=>CryptographicOperations.ZeroMemory(key);
}

public static class NotificationDevEndpoints
{
    private const string Base="/api/v1/me/notifications";
    private const string Event="/api/internal/v1/notifications/ymo";
    public static void UseBoundary(WebApplication app)
    {
        app.Use(async (http,next)=>{
            var path=http.Request.Path;
            if(path.StartsWithSegments(Base,StringComparison.OrdinalIgnoreCase)||path.StartsWithSegments(Event,StringComparison.OrdinalIgnoreCase))
            {
                IdentityHttpHost.Boundary(http);
                if(path.Value is not (Base+"/list" or Base+"/read" or Base+"/preferences" or Event)||
                    !http.Request.IsHttps||http.Request.Host.Host!="ysuper-be-dev.onrender.com"||(http.Request.Host.Port??443)!=443||
                    http.Request.QueryString.HasValue||http.Request.Headers.ContainsKey("Cookie")||http.Request.Headers.ContainsKey("Origin")||
                    !http.Request.HasJsonContentType()||http.Request.Method!="POST")
                {http.Response.StatusCode=400;return;}
            }
            await next(http);
        });
    }
    private static async Task<Guid?> Owner(HttpContext http,AppDbContext db,SessionTokenBindingService binding,
        IdentityAccessPolicy access,NotificationDevOptions settings,string required)
    {
        var ct=http.RequestAborted;
        var bound=await binding.LockAndValidateAsync(http.User,settings.Identity.ClientId,true,ct);
        if(bound is null||!await access.AllowsAsync(http.User,required,ct))return null;
        var email=await db.Users.AsNoTracking().Where(u=>u.Id==bound.UserId).Select(u=>u.Email).SingleOrDefaultAsync(ct);
        return settings.Identity.TestEmails.Contains(email,StringComparer.OrdinalIgnoreCase)?bound.UserId:null;
    }
    public static void Map(WebApplication app,NotificationDevOptions settings)
    {
        // No request-provided subject for the user API. Every operation uses provider token and live session.
        app.MapPost(Base+"/list",async (HttpContext http,NotificationListInput input,AppDbContext db,
            SessionTokenBindingService binding,IdentityAccessPolicy access)=>{
            var ct=http.RequestAborted;await using var tx=await db.Database.BeginTransactionAsync(ct);
            var owner=await Owner(http,db,binding,access,settings,IdentityAccessPolicy.ReadNotifications);
            if(owner is null)return Results.StatusCode(403);
            var page=await new NotificationStore(db).ListAsync(owner.Value,input.After,ct);
            await tx.CommitAsync(ct);return page is null?Results.NotFound():Results.Ok(page);
        }).RequireAuthorization("ysuper-bound-user");
        app.MapPost(Base+"/read",async (HttpContext http,NotificationReadInput input,AppDbContext db,
            SessionTokenBindingService binding,IdentityAccessPolicy access)=>{
            if(input.Id==Guid.Empty)return Results.BadRequest();
            var ct=http.RequestAborted;await using var tx=await db.Database.BeginTransactionAsync(ct);
            var owner=await Owner(http,db,binding,access,settings,IdentityAccessPolicy.WriteNotifications);
            if(owner is null)return Results.StatusCode(403);
            var ok=await new NotificationStore(db).MarkReadAsync(owner.Value,input.Id,DateTimeOffset.UtcNow,ct);
            await tx.CommitAsync(ct);return ok?Results.NoContent():Results.NotFound();
        }).RequireAuthorization("ysuper-bound-user");
        app.MapPost(Base+"/preferences",async (HttpContext http,NotificationPreferenceInput input,AppDbContext db,
            SessionTokenBindingService binding,IdentityAccessPolicy access)=>{
            if(input.TripUpdatesEnabled is not bool enabled)return Results.BadRequest();
            var ct=http.RequestAborted;await using var tx=await db.Database.BeginTransactionAsync(ct);
            var owner=await Owner(http,db,binding,access,settings,IdentityAccessPolicy.WriteNotifications);
            if(owner is null)return Results.StatusCode(403);
            await new NotificationStore(db).SetPreferenceAsync(owner.Value,enabled,ct);
            await tx.CommitAsync(ct);return Results.NoContent();
        }).RequireAuthorization("ysuper-bound-user");
        app.MapPost(Event,async (HttpContext http,TripEventInput input,AppDbContext db)=>{
            var auth=http.Request.Headers.Authorization;
            if(auth.Count!=1||!settings.Accepts(auth[0]))return Results.Unauthorized();
            var e=input.Event();var now=DateTimeOffset.UtcNow;if(!e.IsValid(now))return Results.BadRequest();
            var ct=http.RequestAborted;await using var tx=await db.Database.BeginTransactionAsync(ct);
            var users=await (from u in db.Users.AsNoTracking()
                join m in db.UserRoles.AsNoTracking() on u.Id equals m.UserId
                join r in db.Roles.AsNoTracking() on m.RoleId equals r.Id
                where u.Id==e.Subject && u.EmailConfirmed && u.DisabledAt==null && !u.TwoFactorEnabled
                select new {u.Email,r.Name}).ToListAsync(ct);
            if(users.Count!=1||users[0].Name!=IdentityAccessPolicy.Customer||
                !settings.Identity.TestEmails.Contains(users[0].Email,StringComparer.OrdinalIgnoreCase))return Results.StatusCode(403);
            var result=await new NotificationStore(db).AcceptAsync(e,now,ct);
            if(result==DeliveryOutcome.Conflict)return Results.Conflict();
            await tx.CommitAsync(ct);return Results.NoContent();
        });
    }
}
