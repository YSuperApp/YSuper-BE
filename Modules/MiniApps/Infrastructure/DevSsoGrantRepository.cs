using System.Data.Common;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using YSuper_BE.Data;

namespace YSuper_BE.Modules.MiniApps;

// Infrastructure-only records: never bind these from HTTP. A parent reference is NOT a bearer
// credential; the caller must validate current host stamp/grant/Customer under Identity account lock.
public sealed record ParentReference(Guid UserId, Guid SessionId, string GrantId, string StampHash);
public sealed record StoredSsoGrant(string CodeDigest, ParentReference Parent, CodeBinding Code,
    DateTimeOffset? ConsumedAt, string? LeaseDigest, DateTimeOffset? LeaseExpiresAt, DateTimeOffset? RevokedAt);
public sealed class DevSsoGrantRepository(AppDbContext db)
{
    private const string Table = "public.\"MiniAppSsoGrants\"";
    private const string InsertColumns = "\"CodeDigest\",\"UserId\",\"SessionId\",\"ParentGrantId\",\"ParentStampHash\",\"Challenge\",\"State\",\"Nonce\",\"CodeIssuedAt\",\"CodeExpiresAt\"";
    private const string Columns = "\"CodeDigest\",\"UserId\",\"SessionId\",\"ParentGrantId\",\"ParentStampHash\",\"Challenge\",\"State\",\"Nonce\",\"CodeIssuedAt\",\"CodeExpiresAt\",\"ConsumedAt\",\"LeaseDigest\",\"LeaseExpiresAt\",\"RevokedAt\"";
    private static bool ValidParent(ParentReference p) => p.UserId != Guid.Empty && p.SessionId != Guid.Empty &&
        p.GrantId.Length is > 0 and <= 128 && p.GrantId.All(c => !char.IsControl(c)) &&
        p.StampHash.Length == 64 && p.StampHash.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');
    public static string NewOpaque() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+','-').Replace('/','_');
    public static string? Digest(string? raw)
    {
        if (raw is not { Length: 43 }) return null;
        try
        {
            var bytes = Convert.FromBase64String(raw.Replace('-', '+').Replace('_', '/') + "=");
            if (bytes.Length != 32 || Convert.ToBase64String(bytes).TrimEnd('=').Replace('+','-').Replace('/','_') != raw) return null;
            return Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(raw))).ToLowerInvariant();
        }
        catch (FormatException) { return null; }
    }
    // Every mutation must be in a transaction owned by the caller. The endpoint service must
    // take IdentityAccountLock, verify DB authority, then call these methods and commit.
    private DbCommand Command(string sql, params (string Name,object? Value)[] args)
    {
        var transaction = db.Database.CurrentTransaction ?? throw new InvalidOperationException("SSO store requires transaction.");
        var cmd = db.Database.GetDbConnection().CreateCommand();
        cmd.Transaction = transaction.GetDbTransaction(); cmd.CommandText = sql;
        foreach (var (name,value) in args)
        {
            var p = cmd.CreateParameter(); p.ParameterName = name; p.Value = value ?? DBNull.Value; cmd.Parameters.Add(p);
        }
        return cmd;
    }
    public async Task<string?> InsertCodeAsync(ParentReference parent, HostSessionSnapshot host, string client, string redirect,
        string method, string challenge, string state, string nonce, DateTimeOffset now, CancellationToken ct)
    {
        if (!ValidParent(parent) || !DevSsoContract.ValidHost(host, now) ||
            host.Subject != parent.UserId.ToString("D") || host.SessionId != parent.SessionId.ToString("D") ||
            !DevSsoContract.ValidRequest(client,redirect,method,challenge,state,nonce)) return null;
        var expires = now.Add(DevSsoContract.CodeLifetime);
        if (expires > host.AbsoluteExpiry) expires=host.AbsoluteExpiry;
        if (expires <= now) return null;
        var raw = NewOpaque(); var digest = Digest(raw)!;
        await using var cmd = Command($"INSERT INTO {Table} ({InsertColumns}) VALUES (@digest,@user,@session,@grant,@stamp,@challenge,@state,@nonce,@issued,@expires)",
            ("digest",digest),("user",parent.UserId),("session",parent.SessionId),("grant",parent.GrantId),("stamp",parent.StampHash),
            ("challenge",challenge),("state",state),("nonce",nonce),("issued",now),("expires",expires));
        return await cmd.ExecuteNonQueryAsync(ct)==1 ? raw : null;
    }
    public Task<StoredSsoGrant?> FindCodeAsync(string? raw,CancellationToken ct) => FindAsync(raw,"CodeDigest",ct);
    public Task<StoredSsoGrant?> FindLeaseAsync(string? raw,CancellationToken ct) => FindAsync(raw,"LeaseDigest",ct);
    private async Task<StoredSsoGrant?> FindAsync(string? raw, string approvedColumn,CancellationToken ct)
    {
        var digest=Digest(raw); if (digest is null) return null;
        if (approvedColumn is not ("CodeDigest" or "LeaseDigest")) throw new InvalidOperationException();
        await using var cmd=Command($"SELECT {Columns} FROM {Table} WHERE \"{approvedColumn}\" = @digest LIMIT 2",("digest",digest));
        await using var rr=await cmd.ExecuteReaderAsync(ct);
        if(!await rr.ReadAsync(ct))return null;
        var parent=new ParentReference(rr.GetGuid(1),rr.GetGuid(2),rr.GetString(3),rr.GetString(4));
        var code=new CodeBinding(DevSsoContract.Client,DevSsoContract.Callback,rr.GetString(6),rr.GetString(7),rr.GetString(5),
            DevSsoContract.Issuer,parent.UserId.ToString("D"),parent.SessionId.ToString("D"),DevSsoContract.Scope,
            rr.GetFieldValue<DateTimeOffset>(8),rr.GetFieldValue<DateTimeOffset>(9));
        DateTimeOffset? NullableTime(int index)=>rr.IsDBNull(index)?null:rr.GetFieldValue<DateTimeOffset>(index);
        var found=new StoredSsoGrant(rr.GetString(0),parent,code,NullableTime(10),rr.IsDBNull(11)?null:rr.GetString(11),NullableTime(12),NullableTime(13));
        // A cryptographically vanishing duplicate lease digest is nevertheless fail-closed.
        return await rr.ReadAsync(ct) || !ValidParent(parent) ? null : found;
    }
    public async Task<(string Raw,DateTimeOffset ExpiresAt)?> ConsumeCodeAsync(StoredSsoGrant candidate,HostSessionSnapshot? host,
        string? client,string? redirect,string? verifier,string? state,string? nonce,DateTimeOffset now,bool authenticatedService,CancellationToken ct)
    {
        if(candidate.RevokedAt is not null || !DevSsoContract.CanExchange(candidate.Code,host,client,redirect,verifier,state,nonce,
            now,candidate.ConsumedAt is not null,authenticatedService))return null;
        var end=now.Add(DevSsoContract.LeaseLifetime);if(end>host!.AbsoluteExpiry)end=host.AbsoluteExpiry;
        if(end<=now)return null;
        var raw=NewOpaque();var digest=Digest(raw)!;
        // The compare-and-set is the one-time consume. A stale read cannot mint another lease.
        await using var cmd=Command($"UPDATE {Table} SET \"ConsumedAt\"=@now,\"LeaseDigest\"=@lease,\"LeaseExpiresAt\"=@end WHERE \"CodeDigest\"=@code AND \"ConsumedAt\" IS NULL AND \"LeaseDigest\" IS NULL AND \"RevokedAt\" IS NULL AND \"CodeIssuedAt\"<=@now AND \"CodeExpiresAt\">@now AND \"UserId\"=@user AND \"SessionId\"=@session AND \"ParentGrantId\"=@grant AND \"ParentStampHash\"=@stamp AND \"Challenge\"=@challenge AND \"State\"=@state AND \"Nonce\"=@nonce",
            ("now",now),("lease",digest),("end",end),("code",candidate.CodeDigest),("user",candidate.Parent.UserId),("session",candidate.Parent.SessionId),("grant",candidate.Parent.GrantId),("stamp",candidate.Parent.StampHash),("challenge",candidate.Code.Challenge),("state",candidate.Code.State),("nonce",candidate.Code.Nonce));
        return await cmd.ExecuteNonQueryAsync(ct)==1?(raw,end):null;
    }
    public static bool IsLeaseActive(StoredSsoGrant stored,HostSessionSnapshot? host,DateTimeOffset now,bool authenticatedService)
        => stored.ConsumedAt is { } issued && stored.LeaseExpiresAt is { } expiry && stored.LeaseDigest is not null &&
           DevSsoContract.CanUseLease(new(DevSsoContract.Client,DevSsoContract.Audience,DevSsoContract.Scope,DevSsoContract.Issuer,
             stored.Parent.UserId.ToString("D"),stored.Parent.SessionId.ToString("D"),issued,expiry),host,now,authenticatedService,stored.RevokedAt is not null);
    public async Task<bool> RevokeLeaseAsync(StoredSsoGrant candidate,DateTimeOffset now,CancellationToken ct)
    {
        if(candidate.LeaseDigest is null)return false;
        await using var cmd=Command($"UPDATE {Table} SET \"RevokedAt\"=@now WHERE \"CodeDigest\"=@code AND \"LeaseDigest\"=@lease AND \"RevokedAt\" IS NULL",
            ("now",now),("code",candidate.CodeDigest),("lease",candidate.LeaseDigest));
        return await cmd.ExecuteNonQueryAsync(ct)==1;
    }
}
