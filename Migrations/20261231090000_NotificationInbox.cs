using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using YSuper_BE.Data;

namespace YSuper_BE.Migrations;

// SQL-owned operational inbox, additive only. No seed, ACL, changes to identity or destructive up.
[DbContext(typeof(AppDbContext))]
[Migration("20261231090000_NotificationInbox")]
public sealed class NotificationInbox : Migration
{
    protected override void Up(MigrationBuilder b)
    {
        b.CreateTable(name:"NotificationInbox",schema:"public",columns:t=>new {
            EventId=t.Column<Guid>(type:"uuid",nullable:false),
            UserId=t.Column<Guid>(type:"uuid",nullable:false),
            EventType=t.Column<string>(type:"character varying(40)",maxLength:40,nullable:false),
            OccurredSecond=t.Column<long>(type:"bigint",nullable:false),
            ReceivedAt=t.Column<DateTimeOffset>(type:"timestamp with time zone",nullable:false),
            Visible=t.Column<bool>(type:"boolean",nullable:false),
            ReadAt=t.Column<DateTimeOffset>(type:"timestamp with time zone",nullable:true)
        },constraints:t=>t.PrimaryKey("PK_NotificationInbox",x=>x.EventId));
        b.CreateIndex(name:"IX_NotificationInbox_Owner_Received",schema:"public",table:"NotificationInbox",
            columns:new[]{"UserId","ReceivedAt","EventId"});
        b.CreateTable(name:"NotificationPreferences",schema:"public",columns:t=>new {
            UserId=t.Column<Guid>(type:"uuid",nullable:false),
            TripUpdatesEnabled=t.Column<bool>(type:"boolean",nullable:false)
        },constraints:t=>t.PrimaryKey("PK_NotificationPreferences",x=>x.UserId));
    }
    protected override void Down(MigrationBuilder b)
    {
        b.DropTable(name:"NotificationPreferences",schema:"public");
        b.DropTable(name:"NotificationInbox",schema:"public");
    }
}
