# DEV provisioning / YS-01-004, 008, 009, 006

Owner approved DEV-only, no new cost. Do not change YMo or production.

1. Inventory existing Vercel/Render/Neon resources and plan/quota; reuse only a verified YSuper DEV target. Record nonsecret branch/service IDs; no credentials in docs.
2. Neon: create YSuper project (not YMo), parent clean, branch dev, ysuper database, dedicated runtime and migration roles. Prefer direct TLS connection for migration; pooled runtime if compatible. Never copy production PII to DEV. Review/apply existing empty initial EF migration with exact DEV branch, then verify __EFMigrationsHistory. No schema changes in another DB.
3. Render: DEV Web Service linked to YSuper-BE/dev, Docker build, exposed port via PORT, HTTPS origin. Configure runtime connection secret server-side, CORS after Vercel stable origin is confirmed, /health/ready, and CI-gated deploy when supported. Don't use a broad wildcard or disable TLS verification. Record exact Git SHA.
4. Vercel: YSuper-FE/dev only, verified preview/custom environment or DEV-only project (not main auto-publish), Node 24, npm ci, npm run build:web, dist. EXPO_PUBLIC_API_BASE_URL points to exact Render DEV HTTPS origin; public variable, no secrets. Stable DEV URL.
5. Smoke: browser profile > Về YSuper confirms info API; verify /health/live and /health/ready, approved origin and denied-origin CORS, database migration and DEV branch identity, no production/YMo resource changes. Assert exact deployed commits in both providers.
6. Rollback: previous compatible deployments, dedicated DEV data restore or reviewed forward migration fix; no destructive down migration or parent reset.

Provisioning is blocked until provider access and existing resources/pricing are verified. The baseline CI tests only a localhost PostgreSQL fixture; it does not prove Neon/Render deployment.
