# YSuper-BE

ASP.NET Core / .NET 10 / EF Core / PostgreSQL. The initial API has no business entities yet. YSuper owns central identity and common services; YMo owns the ride domain and its own database.

## Local development

.NET SDK matching global.json. Set the non-committed connection string (local user secrets or environment) before starting. No default database credentials or auto-migration on app start.

    dotnet restore YSuper-BE.csproj --locked-mode
    dotnet build YSuper-BE.csproj --configuration Release --no-restore
    dotnet run --project YSuper-BE.csproj

- GET /api/v1/info: public application metadata.
- GET /health/live: process is running.
- GET /health/ready: PostgreSQL reachable and no pending EF migrations.
- OpenAPI is available only with ASPNETCORE_ENVIRONMENT=Development.
- CORS: exact configured HTTPS origins; loopback HTTP for local Development only. Empty allowlist denies cross-origin access.

## Migrations

Use the dotnet-ef version pinned in dotnet-tools.json. Generate and review an idempotent migration script, test isolated database, then apply to the specifically approved DEV endpoint from a migration role using a direct TLS connection. Do not put credentials in the repo or command history. No destructive down migration without approval. The runtime role has no DDL permission; CI uses a dedicated disposable localhost PostgreSQL fixture. On startup missing connection config fails; readiness stays unhealthy if migration pending.

## Render DEV (not provisioned by committing this file)

Use the approved DEV service linked to GitHub dev and the repository Dockerfile. Container binds Render's PORT, default 8080, runs non-root. Render owns TLS termination; verify external HTTPS and the health response. Set a server-side secret ConnectionStrings__DefaultConnection for the YSuper Neon dev runtime role, with TLS verification enabled. Do not configure the Neon parent/production branch or YMo. Set Cors__AllowedOrigins__0 to the confirmed Vercel DEV HTTPS origin; do not use wildcard. Use isolated staging/production-like runtime configuration for externally hosted DEV, avoiding public development diagnostics. Configure HTTP health /health/ready, auto-deploy after CI checks pass, and record exact SHA. Render service creation, Neon setup, SQL apply, and public PROD are separate approved operations.

## Development workflow

Feature branches → PR → dev. main is release-only. BE CI builds using the locked dependencies, runs real Kestrel and an isolated PostgreSQL service, checks live/readiness before and after the baseline migration, verifies info and CORS, and builds the image; dependency audit is informational and requires triage before release. No DEV or production secrets are needed for CI.

See docs/architecture.md and docs/dev-infrastructure.md. Identity, Users, MiniApps, Notifications, Wallet, Payments and Rewards are module boundaries for future implementation, not separate deployed services. No user/auth/SSO or payment implementation is claimed yet.
