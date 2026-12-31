using System.Security.Cryptography;
using Npgsql;
using YSuper_BE.Modules.Payments.Domain;
using YSuper_BE.Modules.Payments.Infrastructure;
if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||
 Environment.GetEnvironmentVariable("CI_POSTGRES_CONTAINER") is not {Length:64})throw new InvalidOperationException("isolated CI only");
await using var ds=NpgsqlDataSource.Create("Host=127.0.0.1;Port=5432;Database=ysuper_ci;Username=ysuper_ci;Password=fixture_only_password");
static void Check(bool ok,string label){if(!ok)throw new Exception(label);Console.WriteLine("PASS "+label);}
async Task<T> Scalar<T>(string sql,params object[] args){await using var cmd=ds.CreateCommand(sql);foreach(var a in args)cmd.Parameters.AddWithValue(a);return (T)(await cmd.ExecuteScalarAsync())!;}
async Task Execute(string sql){await using var cmd=ds.CreateCommand(sql);await cmd.ExecuteNonQueryAsync();}
await Execute(await File.ReadAllTextAsync("tests/PaymentSandboxVerification/schema.sql"));
var a=Guid.NewGuid();var b=Guid.NewGuid();var actor=Guid.NewGuid();var ac=Guid.NewGuid();var bc=Guid.NewGuid();
var system=Guid.Parse("72000000-0000-0000-0000-000000000001");
var key=RandomNumberGenerator.GetBytes(32);var now=DateTimeOffset.UtcNow;var store=new PaymentSandboxStore(ds);
await Scalar<long>("with n as (insert into payment_sandbox.accounts(id,owner) values($1,$2),($3,$4),($5,NULL) returning 1) select count(*) from n",ac,a,bc,b,system);
foreach(var wallet in new[]{ac,bc})Check(await Scalar<bool>("select payment_sandbox.move($1,NULL,$2,$3,1000,'fixture_credit',$4)",Guid.NewGuid(),system,wallet,actor),"balanced fixture credit (no funding API)");
SandboxProof Proof(Guid id,long amount,string outcome)=>new(Guid.NewGuid(),id,amount,outcome,now.ToUnixTimeSeconds());
byte[] Sign(SandboxProof p)=>HMACSHA256.HashData(key,p.Canonical());
Task<string> Send(SandboxProof p)=>store.OnProof(p,Sign(p),key,now);
var p=Guid.NewGuid();var trip=Guid.NewGuid();
Check(await store.Create(p,a,trip,400)=="pending"&&await store.Create(p,a,trip,400)=="pending"&&
 await store.Create(Guid.NewGuid(),b,trip,400)=="conflict"&&await store.Create(p,a,trip,401)=="conflict","authoritative trip and idempotency");
var unknown=Proof(p,400,"unknown");Check(await Send(unknown)=="unknown"&&await store.Cancel(p,a)=="review","unknown outcome never cancelled or paid");
var captured=Proof(p,400,"captured");Check(await store.OnProof(captured,new byte[32],key,now)=="denied"&&
 await Send(captured with{UnixSeconds=now.AddMinutes(-10).ToUnixTimeSeconds()})=="denied"&&await Send(captured with{AmountVnd=401})=="denied","tamper/stale/amount mismatch");
var duplicate=await Task.WhenAll(Send(captured),Send(captured),Send(Proof(p,400,"captured")));
Check(duplicate.All(s=>s=="paid")&&await Scalar<long>("select count(*) from payment_sandbox.transfers where intent=$1 and kind='capture'",p)==1,"concurrent capture dedup");
Check(await Send(captured with{Outcome="declined"})=="conflict"&&await Send(Proof(p,400,"declined"))=="paid","replay collision and out-of-order no regression");
var refund=Guid.NewGuid();
Check(await store.Refund(p,b,refund,100,actor,true)=="denied"&&await store.Refund(p,a,refund,100,actor,false)=="denied","refund ownership/operator guard");
Check(await store.Refund(p,a,refund,100,actor,true)=="partial_refund"&&await store.Refund(p,a,refund,100,actor,true)=="partial_refund"&&
 await store.Refund(p,a,refund,101,actor,true)=="conflict"&&await store.Refund(p,a,Guid.NewGuid(),301,actor,true)=="denied","partial refund capped and retry idempotent");
Check(await store.Refund(p,a,Guid.NewGuid(),300,actor,true)=="refunded","full remaining refund");
var q=Guid.NewGuid();var r=Guid.NewGuid();
await store.Create(q,a,Guid.NewGuid(),700);await store.Create(r,a,Guid.NewGuid(),700);
var concurrent=await Task.WhenAll(Send(Proof(q,700,"captured")),Send(Proof(r,700,"captured")));
Check(concurrent.Count(s=>s=="paid")==1&&concurrent.Count(s=>s=="failed")==1&&
 await Scalar<long>("select balance from payment_sandbox.accounts where owner=$1",a)==300&&
 await Scalar<long>("select balance from payment_sandbox.accounts where owner=$1",b)==1000,"atomic concurrent debit, insufficient balance, separate user");
var cancelled=Guid.NewGuid();await store.Create(cancelled,b,Guid.NewGuid(),90);
Check(await store.Cancel(cancelled,a)=="denied"&&await store.Cancel(cancelled,b)=="cancelled"&&
 await Send(Proof(cancelled,90,"captured"))=="review","owner-only cancel and late confirmation review");
try{await Execute("UPDATE payment_sandbox.transfers SET amount=amount+1");throw new Exception("journal mutated");}catch(PostgresException){}
Check(await Scalar<long>("select count(*) from payment_sandbox.balance_drift where drift<>0")==0&&
 await Scalar<long>("select count(*) from payment_sandbox.intent_drift where capture_drift<>0 or refund_drift<>0")==0&&
 await Scalar<decimal>("select sum(balance) from payment_sandbox.accounts")==0,"immutable balanced journal and zero reconciliation drift");
CryptographicOperations.ZeroMemory(key);
Console.WriteLine("PASS wallet/payment isolated candidate; no hosted balance, provider or credential");
