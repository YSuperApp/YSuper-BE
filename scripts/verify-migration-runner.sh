#!/usr/bin/env bash
# Isolated Actions PostgreSQL only. This script never uses a cloud credential.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${CI_POSTGRES_CONTAINER:-}" =~ ^[a-f0-9]{64}$ ]] || exit 1
docker exec -i "$CI_POSTGRES_CONTAINER" psql -v ON_ERROR_STOP=1 -U ysuper_ci -d ysuper_ci <<'SQL'
CREATE ROLE ysuper_migration_ci LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'fixture_migrator_only';
CREATE DATABASE ysuper_migration_ci OWNER ysuper_migration_ci;
SQL
docker exec -i "$CI_POSTGRES_CONTAINER" psql -v ON_ERROR_STOP=1 -U ysuper_migration_ci -d ysuper_migration_ci < artifacts/migrations/reviewed-base.sql >/dev/null
export YSUPER_MIGRATION_CONNECTION='Host=127.0.0.1;Port=5432;Database=ysuper_migration_ci;Username=ysuper_migration_ci;Password=fixture_migrator_only;SSL Mode=Disable'
export YSUPER_MIGRATION_EXPECTED_HOST=127.0.0.1 YSUPER_MIGRATION_EXPECTED_DATABASE=ysuper_migration_ci YSUPER_MIGRATION_EXPECTED_ROLE=ysuper_migration_ci
if dotnet bin/Release/net10.0/YSuper-BE.dll --migrate-check; then echo 'Pending Phase04 schema unexpectedly accepted'; exit 1; fi
dotnet bin/Release/net10.0/YSuper-BE.dll --migrate
dotnet bin/Release/net10.0/YSuper-BE.dll --migrate-check
dotnet bin/Release/net10.0/YSuper-BE.dll --migrate
# Wrong destination and wrong role must stop before connecting.
if YSUPER_MIGRATION_EXPECTED_DATABASE=wrong dotnet bin/Release/net10.0/YSuper-BE.dll --migrate; then exit 1; fi
if YSUPER_MIGRATION_EXPECTED_ROLE=ysuper_runtime dotnet bin/Release/net10.0/YSuper-BE.dll --migrate; then exit 1; fi
# Real synthetic future migrations compiled only in a disposable source checkout.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git archive HEAD | tar -x -C "$tmp"
cat > "$tmp/Migrations/20990101000000_ReleaseGateFixture.cs" <<'CS'
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using YSuper_BE.Data;
namespace YSuper_BE.Migrations;
[DbContext(typeof(AppDbContext))]
[Migration("20990101000000_ReleaseGateFixture")]
public sealed class ReleaseGateFixture : Migration
{
    protected override void Up(MigrationBuilder b) => b.CreateTable(
        name: "ReleaseGateFixture",
        columns: t => new { Id = t.Column<Guid>(type: "uuid", nullable: false) },
        constraints: t => t.PrimaryKey("PK_ReleaseGateFixture", x => x.Id));
}
CS
dotnet restore "$tmp/YSuper-BE.csproj" --locked-mode
dotnet build "$tmp/YSuper-BE.csproj" -c Release --no-restore
if dotnet "$tmp/bin/Release/net10.0/YSuper-BE.dll" --migrate-check; then
  echo "Unexpected preflight applied a pending migration"; exit 1
fi
docker exec -i "$CI_POSTGRES_CONTAINER" psql -v ON_ERROR_STOP=1 -U ysuper_migration_ci -d ysuper_migration_ci <<'SQL'
DO $$ BEGIN
 IF to_regclass('public."ReleaseGateFixture"') IS NOT NULL OR
    EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId"='20990101000000_ReleaseGateFixture')
 THEN RAISE EXCEPTION 'Preflight unexpectedly mutated schema or history'; END IF;
END $$;
SQL
dotnet "$tmp/bin/Release/net10.0/YSuper-BE.dll" --migrate
dotnet "$tmp/bin/Release/net10.0/YSuper-BE.dll" --migrate-check
dotnet "$tmp/bin/Release/net10.0/YSuper-BE.dll" --migrate
cat > "$tmp/Migrations/20990101000001_DestructiveGateFixture.cs" <<'CS'
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using YSuper_BE.Data;
namespace YSuper_BE.Migrations;
[DbContext(typeof(AppDbContext))]
[Migration("20990101000001_DestructiveGateFixture")]
public sealed class DestructiveGateFixture : Migration
{
    protected override void Up(MigrationBuilder b) => b.DropTable("ReleaseGateFixture");
}
CS
dotnet build "$tmp/YSuper-BE.csproj" -c Release --no-restore
if dotnet "$tmp/bin/Release/net10.0/YSuper-BE.dll" --migrate; then
  echo 'Unexpected destructive migration success'; exit 1
fi
docker exec -i "$CI_POSTGRES_CONTAINER" psql -v ON_ERROR_STOP=1 -U ysuper_migration_ci -d ysuper_migration_ci <<'SQL'
DO $$ BEGIN
 IF to_regclass('public."ReleaseGateFixture"') IS NULL OR
    NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId"='20990101000000_ReleaseGateFixture') OR
    EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId"='20990101000001_DestructiveGateFixture')
 THEN RAISE EXCEPTION 'Unexpected release fixture history'; END IF;
END $$;
SQL
echo 'PASS isolated real one-shot migration, repeat no-op, wrong target and destructive migration denial'
