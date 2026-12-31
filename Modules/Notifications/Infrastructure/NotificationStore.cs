using Microsoft.EntityFrameworkCore;
using YSuper_BE.Data;

namespace YSuper_BE.Modules.Notifications;

// SQL-owned tables (same operational-store convention as MiniAppSsoGrants).
// All user queries bind the validated subject, never a client-supplied recipient.
public sealed class NotificationStore(AppDbContext db)
{
    public sealed class Row
    {
        public Guid EventId {get;set;}
        public Guid UserId {get;set;}
        public string EventType {get;set;}="";
        public long OccurredSecond {get;set;}
        public DateTimeOffset ReceivedAt {get;set;}
        public DateTimeOffset? ReadAt {get;set;}
    }

    // Caller holds the transaction. Serialize preference changes and event visibility per recipient.
    private Task LockAsync(Guid user,CancellationToken ct) =>
        db.Database.ExecuteSqlInterpolatedAsync($"SELECT pg_advisory_xact_lock(hashtextextended({user.ToString("D")}, 601))",ct);

    public async Task<bool> PreferenceAsync(Guid user,CancellationToken ct)
    {
        var values=await db.Database.SqlQuery<bool>($"""
            SELECT "TripUpdatesEnabled" AS "Value" FROM public."NotificationPreferences" WHERE "UserId"={user}
            """).ToListAsync(ct);
        return values.Count==0 || values.Single();
    }

    public async Task<DeliveryOutcome> AcceptAsync(TripNotification e,DateTimeOffset now,CancellationToken ct)
    {
        if(!e.IsValid(now))throw new ArgumentException("Invalid event.");
        if(db.Database.CurrentTransaction is null)throw new InvalidOperationException("Transaction required.");
        await LockAsync(e.Subject,ct);
        var enabled=await PreferenceAsync(e.Subject,ct);
        var added=await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO public."NotificationInbox" ("EventId","UserId","EventType","OccurredSecond","ReceivedAt","Visible")
            VALUES ({e.EventId},{e.Subject},{e.Type},{e.OccurredSecond},{now.ToUniversalTime()},{enabled})
            ON CONFLICT ("EventId") DO NOTHING
            """,ct);
        if(added==1)return DeliveryOutcome.Accepted;
        var existing=await db.Database.SqlQuery<Row>($"""
            SELECT "EventId","UserId","EventType","OccurredSecond","ReceivedAt","ReadAt"
            FROM public."NotificationInbox" WHERE "EventId"={e.EventId}
            """).ToListAsync(ct);
        var row=existing.Single();
        return row.UserId==e.Subject && row.EventType==e.Type && row.OccurredSecond==e.OccurredSecond
            ? DeliveryOutcome.Duplicate : DeliveryOutcome.Conflict;
    }

    public async Task<NotificationPage?> ListAsync(Guid user,Guid? after,CancellationToken ct)
    {
        const int pageSize=20;
        List<Row> rows;
        if(after is Guid cursor)
        {
            var cursors=await db.Database.SqlQuery<Row>($"""
                SELECT "EventId","UserId","EventType","OccurredSecond","ReceivedAt","ReadAt"
                FROM public."NotificationInbox" WHERE "EventId"={cursor} AND "UserId"={user} AND "Visible"
                """).ToListAsync(ct);
            if(cursors.Count!=1)return null;
            var at=cursors[0].ReceivedAt;
            rows=await db.Database.SqlQuery<Row>($"""
                SELECT "EventId","UserId","EventType","OccurredSecond","ReceivedAt","ReadAt"
                FROM public."NotificationInbox" WHERE "UserId"={user} AND "Visible"
                AND ("ReceivedAt","EventId")<({at},{cursor})
                ORDER BY "ReceivedAt" DESC,"EventId" DESC LIMIT 21
                """).ToListAsync(ct);
        }
        else rows=await db.Database.SqlQuery<Row>($"""
            SELECT "EventId","UserId","EventType","OccurredSecond","ReceivedAt","ReadAt"
            FROM public."NotificationInbox" WHERE "UserId"={user} AND "Visible"
            ORDER BY "ReceivedAt" DESC,"EventId" DESC LIMIT 21
            """).ToListAsync(ct);
        var count=await db.Database.SqlQuery<int>($"""
            SELECT CAST(count(*) AS integer) AS "Value" FROM public."NotificationInbox"
            WHERE "UserId"={user} AND "Visible" AND "ReadAt" IS NULL
            """).SingleAsync(ct);
        return new(rows.Take(pageSize).Select(r=>new NotificationItem(r.EventId,r.EventType,
            DateTimeOffset.FromUnixTimeSeconds(r.OccurredSecond),r.ReadAt is not null)).ToArray(),
            rows.Count>pageSize?rows[pageSize-1].EventId:null,count,await PreferenceAsync(user,ct));
    }

    public async Task<bool> MarkReadAsync(Guid user,Guid id,DateTimeOffset now,CancellationToken ct) =>
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            UPDATE public."NotificationInbox" SET "ReadAt"=COALESCE("ReadAt",{now.ToUniversalTime()})
            WHERE "EventId"={id} AND "UserId"={user} AND "Visible"
            """,ct)==1;

    public async Task SetPreferenceAsync(Guid user,bool enabled,CancellationToken ct)
    {
        if(db.Database.CurrentTransaction is null)throw new InvalidOperationException("Transaction required.");
        await LockAsync(user,ct);
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO public."NotificationPreferences" ("UserId","TripUpdatesEnabled") VALUES ({user},{enabled})
            ON CONFLICT ("UserId") DO UPDATE SET "TripUpdatesEnabled"=EXCLUDED."TripUpdatesEnabled"
            """,ct);
    }
}
