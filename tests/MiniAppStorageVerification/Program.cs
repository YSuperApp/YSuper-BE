using Microsoft.EntityFrameworkCore;
using YSuper_BE.Data;
using YSuper_BE.Modules.MiniApps;

if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true" ||
    Environment.GetEnvironmentVariable("CI_POSTGRES_CONTAINER") is not {Length:64})throw new InvalidOperationException("CI disposable only.");
var options = new DbContextOptionsBuilder<AppDbContext>().UseNpgsql("Host=127.0.0.1;Port=5432;Database=ysuper_ci;Username=ysuper_ci;Password=fixture_only_password").UseOpenIddict().Options;
AppDbContext Open()=>new(options);
static void Check(bool c,string label){if(!c)throw new InvalidOperationException(label);}
const string verifier="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",challenge="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
var parent=new ParentReference(Guid.NewGuid(),Guid.NewGuid(),"synthetic-grant",new string('A',64));
var now=DateTimeOffset.UtcNow;
var host=new HostSessionSnapshot(DevSsoContract.Issuer,parent.UserId.ToString("D"),parent.SessionId.ToString("D"),"Customer",true,now.AddMinutes(10));
var state=DevSsoGrantRepository.NewOpaque();var nonce=DevSsoGrantRepository.NewOpaque();
string? raw=null;
try
{
    await using(var db=Open())
    {
        await using var tx=await db.Database.BeginTransactionAsync();var store=new DevSsoGrantRepository(db);
        Check(await store.InsertCodeAsync(parent,host,DevSsoContract.Client,"https://foreign.example.invalid", "S256",challenge,state,nonce,now,default) is null,"invalid redirect no insert");
        raw=await store.InsertCodeAsync(parent,host,DevSsoContract.Client,DevSsoContract.Callback,"S256",challenge,state,nonce,now,default);
        Check(raw is not null && DevSsoGrantRepository.Digest(raw) is {Length:64},"opaque code minted");
        await tx.CommitAsync();
    }
    // Both consumers read the same unconsumed row before racing the compare-and-set.
    await using var db1=Open(); await using var db2=Open();
    await using var tx1=await db1.Database.BeginTransactionAsync(); await using var tx2=await db2.Database.BeginTransactionAsync();
    var s1=new DevSsoGrantRepository(db1);var s2=new DevSsoGrantRepository(db2);
    var c1=await s1.FindCodeAsync(raw,default);var c2=await s2.FindCodeAsync(raw,default);
    Check(c1 is not null && c2 is not null && c1.ConsumedAt is null && c1.CodeDigest!=raw,"both see digest-only unconsumed code");
    Check(await s1.ConsumeCodeAsync(c1!,host,DevSsoContract.Client,DevSsoContract.Callback,"bad",state,nonce,now,true,default) is null,"wrong proof");
    Check(await s1.ConsumeCodeAsync(c1!,host with{Active=false},DevSsoContract.Client,DevSsoContract.Callback,verifier,state,nonce,now,true,default) is null,"revoked host fails");
    async Task<(string Raw,DateTimeOffset ExpiresAt)?> Race(DevSsoGrantRepository store,StoredSsoGrant row,Microsoft.EntityFrameworkCore.Storage.IDbContextTransaction tx)
    {
        var result=await store.ConsumeCodeAsync(row,host,DevSsoContract.Client,DevSsoContract.Callback,verifier,state,nonce,now,true,default);
        await tx.CommitAsync(); return result;
    }
    var results=await Task.WhenAll(Race(s1,c1!,tx1),Race(s2,c2!,tx2));
    Check(results.Count(x=>x.HasValue)==1,"atomic compare-and-set permits one lease");
    var lease=results.Single(x=>x.HasValue)!.Value;
    Check(lease.Raw!=raw,"distinct credentials");
    await using(var db=Open())
    {
        await using var tx=await db.Database.BeginTransactionAsync();var store=new DevSsoGrantRepository(db);
        var row=await store.FindLeaseAsync(lease.Raw,default);Check(row is not null && row.ConsumedAt is not null,"lease lookup across connection");
        Check(DevSsoGrantRepository.IsLeaseActive(row!,host,now,true),"valid parent lease");
        Check(!DevSsoGrantRepository.IsLeaseActive(row!,host with {Subject=Guid.NewGuid().ToString("D")},now,true),"account isolation");
        Check(!DevSsoGrantRepository.IsLeaseActive(row!,host with {Active=false},now,true),"host revoke");
        Check(!DevSsoGrantRepository.IsLeaseActive(row!,null,now,true),"host unavailable");
        Check(!DevSsoGrantRepository.IsLeaseActive(row!,host,lease.ExpiresAt,true),"lease expires");
        Check(await store.ConsumeCodeAsync(row!,host,DevSsoContract.Client,DevSsoContract.Callback,verifier,state,nonce,now,true,default) is null,"replay denied");
        Check(await store.RevokeLeaseAsync(row!,now,default),"revoke lease");
        Check(!await store.RevokeLeaseAsync(row!,now,default),"repeat revoke no change");
        var revoked=await store.FindLeaseAsync(lease.Raw,default);Check(revoked is not null&&!DevSsoGrantRepository.IsLeaseActive(revoked,host,now,true),"revocation persists");
        await tx.CommitAsync();
    }
    Console.WriteLine("PASS disposable PostgreSQL real atomic single-consume, separate digest-only lease, replay/expiry/host revoke/A-B isolation and revoke persistence; authoritative host endpoint still pending");
}
finally
{
    // Only fixture owner in isolated CI. No runtime DELETE permission.
    if(raw is not null){await using var db=Open();var digest=DevSsoGrantRepository.Digest(raw);await db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM public.\"MiniAppSsoGrants\" WHERE \"CodeDigest\"={digest}");}
}
