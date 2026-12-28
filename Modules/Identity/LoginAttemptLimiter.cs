using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;

namespace YSuper_BE.Modules.Identity;

public sealed record AttemptWindow(int Limit, TimeSpan Duration);
public sealed record LoginThrottlePolicy(
    AttemptWindow Global, AttemptWindow Ip, AttemptWindow Device, AttemptWindow Account, int MaxEntries)
{
    public static LoginThrottlePolicy DevCandidate { get; } = new(
        new(120,TimeSpan.FromMinutes(1)), new(30,TimeSpan.FromMinutes(5)),
        new(12,TimeSpan.FromMinutes(5)), new(10,TimeSpan.FromMinutes(15)),4096);
}

// Process-local bounded defense-in-depth, not a durable or multi-node limiter. All attempts
// consume outer budgets; Identity's DB lockout remains authoritative for password failures.
// Never trust forwarded headers until the immediate proxy boundary is verified.
public sealed class LoginAttemptLimiter : IDisposable
{
    private sealed record Bucket(long Start, int Count, TimeSpan Window);
    private readonly object gate = new();
    private readonly Dictionary<string,Bucket> buckets = new(StringComparer.Ordinal);
    private readonly byte[] key = RandomNumberGenerator.GetBytes(32);
    private readonly TimeProvider time;
    private readonly LoginThrottlePolicy policy;
    private Bucket? global;
    private bool disposed;
    public LoginAttemptLimiter(TimeProvider time, LoginThrottlePolicy policy)
    {
        this.time=time; this.policy=policy;
        if(policy.MaxEntries<3 || policy.MaxEntries>65536 ||
            new[]{policy.Global,policy.Ip,policy.Device,policy.Account}.Any(x =>
                x.Limit<=0 || x.Duration<=TimeSpan.Zero || x.Duration>TimeSpan.FromDays(1)))
            throw new ArgumentOutOfRangeException(nameof(policy));
    }
    // normalizedAccount is bounded normalized Identity email (including unknown accounts).
    // Device ID must be issued/verified by the server; raw browser-provided text is not trusted.
    public bool TryAcquire(IPAddress? peer, Guid deviceId, string? normalizedAccount)
    {
        lock(gate)
        {
            ObjectDisposedException.ThrowIf(disposed,this);
            var now=time.GetTimestamp();
            if(!ConsumeGlobal(now)) return false;
            if(peer is null || deviceId==Guid.Empty) return false;
            var ip=peer.IsIPv4MappedToIPv6 ? peer.MapToIPv4() : peer;
            var ipBytes=ip.GetAddressBytes();
            if(ipBytes.Length==16) Array.Clear(ipBytes,8,8); // aggregate IPv6 privacy-address churn /64
            // Bound attacker-controlled inputs; all malformed/oversized accounts share one bucket.
            var account=normalizedAccount is not null && normalizedAccount.Length is >0 and <=254
                ? normalizedAccount : "<invalid>";
            if(buckets.Count>=policy.MaxEntries-3)
                foreach(var entry in buckets.Where(x=>time.GetElapsedTime(x.Value.Start,now)>=x.Value.Window).ToArray())
                    buckets.Remove(entry.Key);
            var ipOk=Consume("ip:"+Convert.ToHexString(ipBytes),policy.Ip,now);
            var deviceOk=Consume("device:"+deviceId.ToString("D"),policy.Device,now);
            if(!ipOk || !deviceOk) return false; // do not allocate arbitrary account partitions on blocked outer traffic
            return Consume("account:"+account,policy.Account,now);
        }
    }
    public int PartitionCount { get { lock(gate) return buckets.Count; } }
    private bool ConsumeGlobal(long now)
    {
        if(global is null || time.GetElapsedTime(global.Start,now)>=policy.Global.Duration)
            global=new(now,0,policy.Global.Duration);
        if(global.Count>=policy.Global.Limit) return false;
        global=global with { Count=global.Count+1 };
        return true;
    }
    private bool Consume(string raw, AttemptWindow limit, long now)
    {
        var id=Convert.ToHexString(HMACSHA256.HashData(key,Encoding.UTF8.GetBytes(raw)));
        if(!buckets.TryGetValue(id,out var existing))
        {
            if(buckets.Count>=policy.MaxEntries) return false;
            existing=new(now,0,limit.Duration);
        }
        else if(time.GetElapsedTime(existing.Start,now)>=existing.Window)
            existing=new(now,0,limit.Duration);
        if(existing.Count>=limit.Limit) return false;
        buckets[id]=existing with { Count=existing.Count+1 };
        return true;
    }
    public void Dispose()
    {
        lock(gate) { if(disposed) return; disposed=true; buckets.Clear(); CryptographicOperations.ZeroMemory(key); }
    }
}

// A signed server-generated pseudonymous device key is only a throttle signal, not authentication.
// Clients can discard cookies, so per-IP, global and account budgets still apply.
public sealed class LoginDeviceProof(IDataProtectionProvider protection)
{
    private ITimeLimitedDataProtector Protector => protection.CreateProtector("YSuper.LoginDevice.v1").ToTimeLimitedDataProtector();
    public string Issue()=>Protector.Protect(Guid.NewGuid().ToString("D"),TimeSpan.FromDays(1));
    public Guid? Read(string? proof)
    {
        if(string.IsNullOrEmpty(proof) || proof.Length>2048) return null;
        try { return Guid.TryParseExact(Protector.Unprotect(proof),"D",out var id) && id!=Guid.Empty ? id : null; }
        catch(CryptographicException) { return null; }
        catch(FormatException) { return null; }
    }
}
