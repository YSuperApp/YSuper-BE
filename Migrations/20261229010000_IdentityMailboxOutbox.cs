using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using YSuper_BE.Data;

namespace YSuper_BE.Migrations;

// Operational SQL-owned table, deliberately not an EF tracked entity.
// No cloud grants, seeds, or changes to existing account tables.
[DbContext(typeof(AppDbContext))]
[Migration("20261229010000_IdentityMailboxOutbox")]
public sealed class IdentityMailboxOutbox : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        CREATE TABLE public."IdentityMailboxOutbox" (
            "Id" uuid PRIMARY KEY,
            "CreatedAt" timestamptz NOT NULL,
            "ExpiresAt" timestamptz NOT NULL,
            "AvailableAt" timestamptz NOT NULL,
            "Ciphertext" text,
            "State" smallint NOT NULL DEFAULT 0,
            "Attempts" integer NOT NULL DEFAULT 0,
            "LeaseId" uuid,
            "LeaseUntil" timestamptz,
            CONSTRAINT "CK_Mailbox_Expiry" CHECK ("ExpiresAt" > "CreatedAt" AND "ExpiresAt" <= "CreatedAt" + interval '1 day'),
            CONSTRAINT "CK_Mailbox_Attempts" CHECK ("Attempts" BETWEEN 0 AND 5),
            CONSTRAINT "CK_Mailbox_State" CHECK (
                ("State" = 0 AND "Ciphertext" IS NOT NULL AND "LeaseId" IS NULL AND "LeaseUntil" IS NULL) OR
                ("State" = 1 AND "Ciphertext" IS NOT NULL AND "LeaseId" IS NOT NULL AND "LeaseUntil" IS NOT NULL) OR
                ("State" IN (2,3) AND "Ciphertext" IS NULL AND "LeaseId" IS NULL AND "LeaseUntil" IS NULL)
            ),
            CONSTRAINT "CK_Mailbox_Ciphertext" CHECK ("Ciphertext" IS NULL OR length("Ciphertext") BETWEEN 1 AND 8192)
        );
        CREATE INDEX "IX_Mailbox_Available" ON public."IdentityMailboxOutbox" ("AvailableAt", "CreatedAt") WHERE "State" IN (0,1);
        CREATE INDEX "IX_Mailbox_Expiry" ON public."IdentityMailboxOutbox" ("ExpiresAt") WHERE "State" IN (0,1);
        """);
    protected override void Down(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql("""DROP TABLE public."IdentityMailboxOutbox";""");
}
