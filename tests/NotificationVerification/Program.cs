using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using YSuper_BE.Data;
using YSuper_BE.Modules.Identity;
using YSuper_BE.Modules.Notifications;

if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true" ||
    Environment.GetEnvironmentVariable("CI_POSTGRES_CONTAINER") is not {Length:64})throw new InvalidOperationException("CI only.");
static void Check(bool ok,string label){if(!ok)throw new InvalidOperationException(label);Console.WriteLine("PASS "+label);}
var options=new DbContextOptionsBuilder<AppDbContext>().UseNpgsql("Host=127.0.0.1;Port=5432;Database=ysuper_ci;Username=ysuper_ci;Password=fixture_only_password").UseOpenIddict().Options;
AppDbContext Open()=>new(options);
var owner=Guid.NewGuid();var other=Guid.NewGuid();var now=DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
TripNotification Make(Guid user){var id=Guid.NewGuid();return new(id,"ymo","trip.completed",TripNotification.DevIssuer,user,now,id,1);}
var evt=Make(owner);
Check(evt.IsValid(now)&&!(evt with{Source="foreign"}).IsValid(now)&&!(evt with{Type="arbitrary"}).IsValid(now)&&
    !(evt with{Issuer="https://foreign.invalid/"}).IsValid(now)&&!(evt with{CorrelationId=Guid.NewGuid()}).IsValid(now)&&
    !(evt with{OccurredAt=now.AddDays(-8)}).IsValid(now),"strict event envelope");
var cfg=new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?>()).Build();
Check(NotificationDevOptions.Load(cfg,false,null) is null,"default disabled");
var key=Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+','-').Replace('/','_');
cfg["Notifications:Dev:Enabled"]="true";cfg["Notifications:Dev:ServiceKey"]=key;
var identity=new IdentityHttpOptions(new Uri(TripNotification.DevIssuer),"ysuper-web-dev",new Uri("https://ysuper-fe-dev.vercel.app/api/auth-callback"),["phase2-a@example.invalid"]);
using var machine=NotificationDevOptions.Load(cfg,true,identity)!;
Check(machine.Accepts("YSuper-Notification "+key)&&!machine.Accepts("Bearer "+key)&&!machine.Accepts("YSuper-Notification "+new string('A',43)),"machine credential boundary");
try{NotificationDevOptions.Load(cfg,false,identity);throw new Exception("edge accepted");}catch(InvalidOperationException){}
cfg["MiniApps:YMoDev:ServiceKey"]=key;try{NotificationDevOptions.Load(cfg,true,identity);throw new Exception("key reuse accepted");}catch(InvalidOperationException){}
async Task<DeliveryOutcome> Deliver(TripNotification e){await using var db=Open();await using var tx=await db.Database.BeginTransactionAsync();
    var result=await new NotificationStore(db).AcceptAsync(e,now,default);await tx.CommitAsync();return result;}
async Task SetPref(Guid user,bool value){await using var db=Open();await using var tx=await db.Database.BeginTransactionAsync();
    await new NotificationStore(db).SetPreferenceAsync(user,value,default);await tx.CommitAsync();}
try{
    var results=await Task.WhenAll(Deliver(evt),Deliver(evt));
    Check(results.Count(x=>x==DeliveryOutcome.Accepted)==1&&results.Count(x=>x==DeliveryOutcome.Duplicate)==1,"concurrent replay deduplication");
    Check(await Deliver(evt with{Subject=other})==DeliveryOutcome.Conflict,"event owner conflict");
    await using var db=Open();var store=new NotificationStore(db);
    var first=await store.ListAsync(owner,null,default);
    Check(first is {Unread:1,TripUpdatesEnabled:true}&&first.Items.Single().Id==evt.EventId,"owner list and badge");
    Check((await store.ListAsync(other,null,default))!.Items.Count==0&&await store.ListAsync(other,evt.EventId,default) is null&&
        !await store.MarkReadAsync(other,evt.EventId,now,default),"foreign cursor/read rejected");
    Check(await store.MarkReadAsync(owner,evt.EventId,now,default)&&await store.MarkReadAsync(owner,evt.EventId,now.AddMinutes(1),default)&&
        (await store.ListAsync(owner,null,default))!.Unread==0,"owner read idempotent");
    await SetPref(owner,false);var muted=Make(owner);Check(await Deliver(muted)==DeliveryOutcome.Accepted,"muted event durably deduped");
    await SetPref(owner,true);Check(await Deliver(muted)==DeliveryOutcome.Duplicate&&(await store.ListAsync(owner,null,default))!.Items.Count==1,"muted replay never resurfaces");
    foreach(var n in Enumerable.Range(0,21))Check(await Deliver(Make(owner))==DeliveryOutcome.Accepted,"synthetic page item");
    var page=await store.ListAsync(owner,null,default);var rest=await store.ListAsync(owner,page!.NextCursor,default);
    Check(page.Items.Count==20&&rest!.Items.Count==2&&rest.NextCursor is null&&
        !page.Items.Select(x=>x.Id).Intersect(rest.Items.Select(x=>x.Id)).Any(),"stable owner keyset pagination");
}finally{
    await using var db=Open();
    await db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM public.\"NotificationInbox\" WHERE \"UserId\"={owner} OR \"UserId\"={other}");
    await db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM public.\"NotificationPreferences\" WHERE \"UserId\"={owner} OR \"UserId\"={other}");
}
Console.WriteLine("PASS notification foundation isolated PostgreSQL; no hosted credentials or events");
