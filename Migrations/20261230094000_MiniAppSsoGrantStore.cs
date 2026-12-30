using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using YSuper_BE.Data;

namespace YSuper_BE.Migrations;

// SQL-owned operational store. New table + ordinary indexes only, deliberately compatible
// with the existing automatic additive migration allowlist. No role/grant/seed/data DML.
[DbContext(typeof(AppDbContext))]
[Migration("20261230094000_MiniAppSsoGrantStore")]
public sealed class MiniAppSsoGrantStore : Migration
{
    protected override void Up(MigrationBuilder b)
    {
        b.CreateTable(name: "MiniAppSsoGrants", schema: "public", columns: t => new
        {
            CodeDigest = t.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
            UserId = t.Column<Guid>(type: "uuid", nullable: false),
            SessionId = t.Column<Guid>(type: "uuid", nullable: false),
            ParentGrantId = t.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
            ParentStampHash = t.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
            Challenge = t.Column<string>(type: "character varying(43)", maxLength: 43, nullable: false),
            State = t.Column<string>(type: "character varying(43)", maxLength: 43, nullable: false),
            Nonce = t.Column<string>(type: "character varying(43)", maxLength: 43, nullable: false),
            CodeIssuedAt = t.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
            CodeExpiresAt = t.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
            ConsumedAt = t.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
            LeaseDigest = t.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
            LeaseExpiresAt = t.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
            RevokedAt = t.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
        }, constraints: t => t.PrimaryKey("PK_MiniAppSsoGrants", x => x.CodeDigest));
        b.CreateIndex(name: "IX_MiniAppSsoGrants_LeaseDigest", schema: "public", table: "MiniAppSsoGrants", column: "LeaseDigest");
        b.CreateIndex(name: "IX_MiniAppSsoGrants_CodeExpiresAt", schema: "public", table: "MiniAppSsoGrants", column: "CodeExpiresAt");
    }
    protected override void Down(MigrationBuilder b) => b.DropTable(name: "MiniAppSsoGrants", schema: "public");
}
