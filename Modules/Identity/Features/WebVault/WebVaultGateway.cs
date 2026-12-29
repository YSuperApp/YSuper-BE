using System.Data;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using NpgsqlTypes;
using YSuper_BE.Data;

namespace YSuper_BE.Modules.Identity;

// Exact DEV service-to-service boundary. This is NOT an end-user authentication
// scheme; never expose the key to browser clients or use it for other API routes.
public sealed class WebVaultGatewayOptions : IDisposable
{
    internal byte[] ServiceKey { get; }
    internal byte[] EncryptionKey { get; }
    private WebVaultGatewayOptions(byte[] serviceKey,byte[] encryptionKey)
    { ServiceKey=serviceKey;EncryptionKey=encryptionKey; }
    public static WebVaultGatewayOptions? Load(IConfiguration config,IdentityHttpOptions? flows)
    {
        var section=config.GetSection("IdentityServer:UserFlows:WebVault");
        if(!section.GetValue<bool>("Enabled"))return null;
        if(flows is null||flows.Issuer.AbsoluteUri!="https://ysuper-be-dev.onrender.com/"||
            flows.ClientId!="ysuper-web-dev"||flows.Redirect.AbsoluteUri!="https://ysuper-fe-dev.vercel.app/api/auth-callback")
            throw new InvalidOperationException("Web vault requires exact DEV Identity user flows.");
        var service=WebVaultGateway.Decode32(section["ServiceKey"]);
        var encryption=WebVaultGateway.Decode32(section["EncryptionKey"]);
        if(service is null||encryption is null||CryptographicOperations.FixedTimeEquals(service,encryption))
            throw new InvalidOperationException("Web vault requires independent 256-bit service and encryption keys.");
        return new(service,encryption);
    }
    public void Dispose(){CryptographicOperations.ZeroMemory(ServiceKey);CryptographicOperations.ZeroMemory(EncryptionKey);}
}

public static class WebVaultGateway
{
    internal static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web){MaxDepth=8};
    private const string AuthPrefix="YSuper-Web-Bff ";
    private const int MaxBody=32768;
    internal static byte[]? Decode32(string? value)
    {
        if(value is null||value.Length!=43)return null;
        try{var bytes=WebEncoders.Base64UrlDecode(value);return bytes.Length==32&&WebEncoders.Base64UrlEncode(bytes)==value?bytes:null;}
        catch(FormatException){return null;}
    }
    public static void Map(WebApplication app,WebVaultGatewayOptions settings)
    {
        app.MapPost("/identity/web-vault/v1/{operation}",async (HttpContext http,string operation,AppDbContext db)=>{
            // IdentityRuntime verifies exact trusted HTTPS host first. Reject browser headers,
            // query parameters and invalid credentials BEFORE reading body or resolving any records.
            if(!http.Request.IsHttps||!string.Equals(http.Request.Host.Host,"ysuper-be-dev.onrender.com",StringComparison.OrdinalIgnoreCase)||
                (http.Request.Host.Port??443)!=443||http.Request.QueryString.HasValue||
                http.Request.Headers.ContainsKey("Origin")||http.Request.Headers.ContainsKey("Cookie"))
                return Results.StatusCode(400);
            var auth=http.Request.Headers.Authorization;
            var candidate=auth.Count==1&&auth[0] is string value&&value.StartsWith(AuthPrefix,StringComparison.Ordinal)
                ?Decode32(value[AuthPrefix.Length..]):null;
            bool authenticated=candidate is not null&&CryptographicOperations.FixedTimeEquals(candidate,settings.ServiceKey);
            if(candidate is not null)CryptographicOperations.ZeroMemory(candidate);
            if(!authenticated)return Results.StatusCode(401);
            var feature=http.Features.Get<IHttpMaxRequestBodySizeFeature>();
            if(feature is {IsReadOnly:false})feature.MaxRequestBodySize=MaxBody;
            if(http.Request.ContentLength>MaxBody||!http.Request.HasJsonContentType())return Results.StatusCode(400);
            try
            {
                var request=await http.Request.ReadFromJsonAsync<WebVaultRequest>(Json,http.RequestAborted);
                if(request is null)return Results.StatusCode(400);
                var result=await new BackendWebSessionVault(db,settings.EncryptionKey,http.RequestAborted).Execute(operation,request);
                return Results.Json(result,Json);
            }
            catch(VaultRejectedException){return Results.StatusCode(400);}
            catch(JsonException){return Results.StatusCode(400);}
            catch(BadHttpRequestException){return Results.StatusCode(400);}
            catch(OperationCanceledException) when(http.RequestAborted.IsCancellationRequested){return Results.StatusCode(503);}
            catch(Exception){return Results.StatusCode(503);} // never log SQL, ciphertext, raw exceptions or tokens
        }).WithMetadata(new Microsoft.AspNetCore.Cors.DisableCorsAttribute());
    }
}

public sealed record WebVaultMaterial(string? Access,string? Refresh,string? Sub,string? Nonce,string? Sid,long Deadline);
public sealed record WebVaultRequest(string? Browser,string? Handle,string? State,string? Lease,WebVaultMaterial? Material,int AccessSeconds,string? Proof);
internal sealed class VaultRejectedException : Exception { }

// SQL-owned existing migration tables. All operations use the Backend's existing
// restricted AppDbContext login. No DDL, DELETE, schema changes, owner connection or new role.
internal sealed class BackendWebSessionVault(AppDbContext db,byte[] key,CancellationToken ct)
{
    private const string Context="ysuper-bff-session-v1|https://ysuper-fe-dev.vercel.app|https://ysuper-be-dev.onrender.com/|ysuper-web-dev|";
    private const string Sessions="public.\"IdentityWebSessions\"",Browsers="public.\"IdentityWebBrowsers\"";
    private static string? Digest(string? value)=>WebVaultGateway.Decode32(value) is null?null:
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value!))).ToLowerInvariant();
    private static string RequireDigest(string? v)=>Digest(v)??throw new VaultRejectedException();
    private static bool Token(string? v,int max=8192)=>v is not null&&v.Length>=1&&v.Length<=max&&v.All(ch=>ch>='!'&&ch<='~');
    private static bool Id(string? text)=>Guid.TryParseExact(text,"D",out var id)&&id!=Guid.Empty;
    private static int Lifetime(int n)=>n is >=1 and <=900?n:throw new VaultRejectedException();
    private static WebVaultMaterial Material(WebVaultMaterial? v)
    {
        if(v is null||!Token(v.Access)||!Token(v.Refresh)||v.Access==v.Refresh||!Id(v.Sub)||!Id(v.Sid)||
            WebVaultGateway.Decode32(v.Nonce) is null||v.Deadline<=0||v.Deadline>DateTimeOffset.UtcNow.ToUnixTimeSeconds()+604830)
            throw new VaultRejectedException();
        return v;
    }
    private string Encrypt(string associated,byte[] data,int max)
    {
        var iv=RandomNumberGenerator.GetBytes(12);var encrypted=new byte[data.Length];var tag=new byte[16];
        using var aes=new AesGcm(key,16);
        aes.Encrypt(iv,data,encrypted,tag,Encoding.UTF8.GetBytes(Context+associated));
        var result=WebEncoders.Base64UrlEncode([..iv,..tag,..encrypted]);
        if(result.Length>max)throw new VaultRejectedException();return result;
    }
    private byte[] Decrypt(string associated,string? ciphertext,int max)
    {
        if(ciphertext is null||ciphertext.Length<39||ciphertext.Length>max)throw new VaultRejectedException();
        var raw=WebEncoders.Base64UrlDecode(ciphertext);
        if(raw.Length<29||WebEncoders.Base64UrlEncode(raw)!=ciphertext)throw new VaultRejectedException();
        var plain=new byte[raw.Length-28];using var aes=new AesGcm(key,16);
        aes.Decrypt(raw.AsSpan(0,12),raw.AsSpan(28),raw.AsSpan(12,16),plain,Encoding.UTF8.GetBytes(Context+associated));
        return plain;
    }
    private string Seal(string id,Guid version,WebVaultMaterial material)=>
        Encrypt(id+"|"+version.ToString("D"),JsonSerializer.SerializeToUtf8Bytes(Material(material),WebVaultGateway.Json),32768);
    private WebVaultMaterial Open(Dictionary<string,object?> row)=>Material(
        JsonSerializer.Deserialize<WebVaultMaterial>(Decrypt(Str(row,"id_digest")+"|"+((Guid)row["version"]!).ToString("D"),
            Str(row,"ciphertext"),32768),WebVaultGateway.Json));
    private string SealProof(string id,string? proof)=>Token(proof,4096)?
        Encrypt(id+"|revoke-only",Encoding.UTF8.GetBytes(proof!),8192):throw new VaultRejectedException();
    private string? OpenProof(string? id,string? cipher)
    {
        if(id is null)return null;
        try{var value=Encoding.UTF8.GetString(Decrypt(id+"|revoke-only",cipher,8192));return Token(value,4096)?value:null;}
        catch{return null;}
    }
    private static string? Str(Dictionary<string,object?>? row,string name)=>row?.GetValueOrDefault(name) as string;
    private static bool True(Dictionary<string,object?>? row,string name)=>row?.GetValueOrDefault(name) is true;
    private static object Status(string status)=>new {status};
    // Positional parameters, values only, explicit PostgreSQL types and bounded execution.
    private async Task<List<Dictionary<string,object?>>> Query(string sql,params object?[] args)
    {
        var conn=(NpgsqlConnection)db.Database.GetDbConnection();
        if(conn.State!=ConnectionState.Open)await conn.OpenAsync(ct);
        await using var cmd=new NpgsqlCommand(sql,conn){CommandTimeout=5};
        foreach(var x in args)
        {
            var type=x switch{Guid=>NpgsqlDbType.Uuid,int=>NpgsqlDbType.Integer,long=>NpgsqlDbType.Bigint,_=>NpgsqlDbType.Text};
            cmd.Parameters.Add(new NpgsqlParameter{NpgsqlDbType=type,Value=x??DBNull.Value});
        }
        await using var reader=await cmd.ExecuteReaderAsync(ct);
        var rows=new List<Dictionary<string,object?>>();
        while(await reader.ReadAsync(ct))
        {
            var row=new Dictionary<string,object?>();
            for(var i=0;i<reader.FieldCount;i++)row.Add(reader.GetName(i),reader.IsDBNull(i)?null:reader.GetValue(i));
            rows.Add(row);
        }
        return rows;
    }
    private async Task<Dictionary<string,object?>?> One(string sql,params object?[] args)=>(await Query(sql,args)).SingleOrDefault();
    private async Task Expire(string id)=>_ = await Query($"""
        UPDATE {Sessions} SET state='terminal',ciphertext=NULL,lease_until=NULL
        WHERE id_digest=$1 AND state<>'terminal' AND (expires_at<=clock_timestamp()
        OR (state='refreshing' AND lease_until<=clock_timestamp()))
        """,id);
    private async Task<(string Status,WebVaultMaterial? Material)> Inspect(string id)
    {
        await Expire(id);
        var row=await One($"""
            SELECT id_digest,version,ciphertext,state,access_expires_at>clock_timestamp() AS access_valid
            FROM {Sessions} WHERE id_digest=$1 AND expires_at>clock_timestamp()
            """,id);
        var state=Str(row,"state");
        if(row is null||state=="terminal")return ("signed_out",null);
        if(state=="refreshing")return ("refreshing",null);
        if(!True(row,"access_valid"))return ("refresh_due",null);
        return ("active",Open(row));
    }
    private async Task<object> BrowserStatus(WebVaultRequest r)
    {
        var bid=Digest(r.Browser);var sid=Digest(r.Handle);if(bid is null)return Status("signed_out");
        var row=await One($"SELECT phase,session_digest,tx_expires_at>clock_timestamp() AS tx_valid FROM {Browsers} WHERE id_digest=$1",bid);
        if(Str(row,"phase")!="active")return Status(True(row,"tx_valid")?"login_pending":"signed_out");
        if(sid is null||Str(row,"session_digest")!=sid)return Status("logout_required");
        var state=await Inspect(sid);
        if(state.Status=="signed_out")return Status("logout_required");
        // Read-only profile bridge does not return refresh token, nonce or proof.
        return state.Material is {} m?new{status="active",material=new{access=m.Access,sub=m.Sub,sid=m.Sid}}:Status(state.Status);
    }
    private async Task<object> Complete(WebVaultRequest r)
    {
        var bid=RequireDigest(r.Browser);var generation=RequireDigest(r.State);var material=Material(r.Material);
        var handle=WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));var id=RequireDigest(handle);var version=Guid.NewGuid();
        var row=await One($"""
            WITH locked AS MATERIALIZED (
                SELECT id_digest FROM {Browsers} WHERE id_digest=$1 AND phase='claimed' AND tx_digest=$2
                 AND tx_expires_at>clock_timestamp() FOR UPDATE
            ), deadline AS MATERIALIZED (
                SELECT LEAST(to_timestamp($7::double precision),statement_timestamp()+interval '604800 seconds') AS expiry
            ), fresh AS (
                INSERT INTO {Sessions}(id_digest,version,expires_at,access_expires_at,state,ciphertext,revocation_ciphertext)
                SELECT $3,$4,expiry,LEAST(expiry,statement_timestamp()+($8::int*interval '1 second')),'active',$5,$6
                FROM locked CROSS JOIN deadline WHERE expiry>statement_timestamp()+interval '1 second'
                RETURNING id_digest,expires_at
            ), linked AS (
                UPDATE {Browsers} b SET phase='active',tx_digest=NULL,tx_expires_at=NULL,session_digest=f.id_digest,changed_at=statement_timestamp()
                FROM locked l CROSS JOIN fresh f WHERE b.id_digest=l.id_digest RETURNING b.id_digest
            ) SELECT floor(extract(epoch FROM (fresh.expires_at-clock_timestamp())))::int AS ttl FROM fresh CROSS JOIN linked
            """,bid,generation,id,version,Seal(id,version,material),SealProof(id,r.Proof),material.Deadline,Lifetime(r.AccessSeconds));
        return new {value=row?.GetValueOrDefault("ttl") is int ttl&&ttl>0?new{handle,ttl}:null};
    }
    private async Task<object> ClaimRefresh(WebVaultRequest r)
    {
        var bid=Digest(r.Browser);var id=Digest(r.Handle);if(bid is null||id is null)return Status("signed_out");
        await Expire(id);
        var row=await One($"""
            UPDATE {Sessions} s SET state='refreshing',lease_until=LEAST(expires_at,clock_timestamp()+interval '45 seconds')
             WHERE id_digest=$1 AND state='active' AND access_expires_at<=clock_timestamp() AND expires_at>clock_timestamp()
             AND EXISTS(SELECT 1 FROM {Browsers} WHERE id_digest=$2 AND phase='active' AND session_digest=s.id_digest)
             RETURNING id_digest,version,ciphertext
            """,id,bid);
        if(row is not null)return new{status="claimed",lease=((Guid)row["version"]!).ToString("D"),material=Open(row)};
        // Never reveal another browser's material; return status only.
        var linked=await One($"SELECT id_digest FROM {Browsers} WHERE id_digest=$1 AND phase='active' AND session_digest=$2",bid,id);
        return linked is null?Status("signed_out"):Status((await Inspect(id)).Status);
    }
    private async Task<object> CompleteRefresh(WebVaultRequest r)
    {
        var bid=RequireDigest(r.Browser);var id=RequireDigest(r.Handle);
        if(!Guid.TryParseExact(r.Lease,"D",out var lease))throw new VaultRejectedException();
        var row=await One($"""
            SELECT id_digest,version,ciphertext FROM {Sessions} s
            WHERE id_digest=$1 AND version=$2 AND state='refreshing' AND lease_until>clock_timestamp()
            AND expires_at>clock_timestamp() AND EXISTS(SELECT 1 FROM {Browsers} WHERE id_digest=$3 AND phase='active' AND session_digest=s.id_digest)
            """,id,lease,bid);
        if(row is null){await Abort(r);return Status("signed_out");}
        var old=Open(row);var next=Material(r.Material);
        if(old.Sub!=next.Sub||old.Sid!=next.Sid||old.Nonce!=next.Nonce||old.Deadline!=next.Deadline||
            old.Access==next.Access||old.Refresh==next.Refresh)throw new VaultRejectedException();
        var version=Guid.NewGuid();
        var saved=await One($"""
            UPDATE {Sessions} s SET version=$3,ciphertext=$4,state='active',lease_until=NULL,
            access_expires_at=LEAST(expires_at,clock_timestamp()+($5::int*interval '1 second'))
            WHERE id_digest=$1 AND version=$2 AND state='refreshing' AND lease_until>clock_timestamp() AND expires_at>clock_timestamp()
            AND EXISTS(SELECT 1 FROM {Browsers} WHERE id_digest=$6 AND phase='active' AND session_digest=s.id_digest)
            RETURNING id_digest
            """,id,lease,version,Seal(id,version,next),Lifetime(r.AccessSeconds),bid);
        if(saved is not null)return Status("refreshed");
        await Abort(r);return Status("signed_out");
    }
    private async Task<object> Abort(WebVaultRequest r)
    {
        var bid=RequireDigest(r.Browser);var id=RequireDigest(r.Handle);
        if(!Guid.TryParseExact(r.Lease,"D",out var lease))throw new VaultRejectedException();
        await Query($"""
            UPDATE {Sessions} s SET state='terminal',ciphertext=NULL,lease_until=NULL
            WHERE id_digest=$1 AND version=$2 AND state='refreshing'
            AND EXISTS(SELECT 1 FROM {Browsers} WHERE id_digest=$3 AND phase='active' AND session_digest=s.id_digest)
            """,id,lease,bid);
        return Status("signed_out");
    }
    private async Task<object> Logout(WebVaultRequest r)
    {
        var bid=Digest(r.Browser);var sid=Digest(r.Handle);
        if(bid is null||(r.Handle is not null&&sid is null))return Status("signed_out");
        var row=await One($"""
            WITH locked AS MATERIALIZED (
                SELECT id_digest,phase,session_digest FROM {Browsers}
                WHERE id_digest=$1 AND ($2::text IS NULL OR session_digest=$2) FOR UPDATE
            ), previous AS MATERIALIZED (
                SELECT s.id_digest,s.revocation_ciphertext FROM {Sessions} s JOIN locked l ON s.id_digest=l.session_digest FOR UPDATE OF s
            ), cleared AS (
                UPDATE {Sessions} s SET state='terminal',ciphertext=NULL,lease_until=NULL,revocation_ciphertext=NULL
                FROM previous p WHERE s.id_digest=p.id_digest RETURNING s.id_digest
            ), reset AS (
                UPDATE {Browsers} b SET phase='idle',tx_digest=NULL,tx_expires_at=NULL,session_digest=NULL,changed_at=statement_timestamp()
                FROM locked l WHERE b.id_digest=l.id_digest RETURNING b.id_digest
            ) SELECT l.phase,p.id_digest,p.revocation_ciphertext FROM locked l JOIN reset r USING(id_digest)
                LEFT JOIN previous p ON l.session_digest=p.id_digest LEFT JOIN cleared c ON c.id_digest=p.id_digest
            """,bid,sid);
        var phase=Str(row,"phase");
        if(phase=="claimed")return Status("local_logout_only");
        if(phase!="active")return Status("signed_out");
        var proof=OpenProof(Str(row,"id_digest"),Str(row,"revocation_ciphertext"));
        return proof is null?Status("local_logout_only"):new{status="revocation_required",proof};
    }
    public async Task<object> Execute(string operation,WebVaultRequest r)
    {
        switch(operation)
        {
            case "begin":
                return new {ok=await One($"""
                    INSERT INTO {Browsers} AS b(id_digest,phase,tx_digest,tx_expires_at)
                    VALUES($1,'pending',$2,statement_timestamp()+interval '300 seconds')
                    ON CONFLICT(id_digest) DO UPDATE SET phase='pending',tx_digest=EXCLUDED.tx_digest,
                    tx_expires_at=EXCLUDED.tx_expires_at,session_digest=NULL,changed_at=statement_timestamp()
                    WHERE b.phase<>'active' RETURNING id_digest
                    """,RequireDigest(r.Browser),RequireDigest(r.State)) is not null};
            case "claim":
                return new {ok=await One($"""
                    UPDATE {Browsers} SET phase='claimed',changed_at=statement_timestamp()
                    WHERE id_digest=$1 AND phase='pending' AND tx_digest=$2 AND tx_expires_at>clock_timestamp() RETURNING id_digest
                    """,RequireDigest(r.Browser),RequireDigest(r.State)) is not null};
            case "cancel":
                await Query($"""
                    UPDATE {Browsers} SET phase='idle',tx_digest=NULL,tx_expires_at=NULL,changed_at=statement_timestamp()
                    WHERE id_digest=$1 AND phase='claimed' AND tx_digest=$2
                    """,RequireDigest(r.Browser),RequireDigest(r.State));return new{ok=true};
            case "complete":return await Complete(r);
            case "status":return await BrowserStatus(r);
            case "refresh-claim":return await ClaimRefresh(r);
            case "refresh-complete":return await CompleteRefresh(r);
            case "refresh-abort":return await Abort(r);
            case "logout":return await Logout(r);
            default:throw new VaultRejectedException();
        }
    }
}
