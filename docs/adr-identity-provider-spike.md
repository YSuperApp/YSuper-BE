# ADR proposal: Phase 02 Identity provider spike (YS-00-003 / YS-02-001)

Status: proposed, isolated CI proof. Do not merge into DEV as an authentication deployment or copy fixture authentication into the actual backend.

## Candidate
ASP.NET Core Identity 10.0.16 for password hashing, email verification, lockout, user/role EF store; OpenIddict 7.10.1 (Apache-2.0, supports ASP.NET Core 10) for standards-based OAuth/OIDC code + S256 PKCE and discovery/JWKS. Npgsql EF 10.0.3, PostgreSQL. No new vendor subscription, identity ownership YSuper. Managed IdP reduces key/patch/availability responsibility but requires selection, cost, data and integration review. No credentials shared with YMo.

Sources:
- https://documentation.openiddict.com/integrations/aspnet-core
- https://www.nuget.org/packages/OpenIddict.AspNetCore/7.10.1
- https://www.nuget.org/packages/OpenIddict.EntityFrameworkCore/7.10.1
- https://github.com/openiddict/openiddict-core
- https://documentation.openiddict.com/configuration/proof-key-for-code-exchange

## Proof scope
Disposable, dedicated PostgreSQL CI database with loopback-only fixture. Real Identity UserManager/SignInManager and OpenIddict server+validation, normalized email uniqueness and opaque GUID subjects, password hash, confirmed-email login, disabled/bad credential/lockout denial, exact redirects, PKCE, discovery/JWKS, code exchange/replay, audience/scoped validation, protected profile. Fixture password generated per run and masked; never deployed, no actual user email, no production connection, no session or token log. Ephemeral keys and HTTP bypass only inside CI fixture. Restore lock artifact must be reviewed and committed before production-grade implementation.

## Proposed actual DEV (requires owner/provider policy sign-off)
Issuer https://ysuper-be-dev.onrender.com/ (canonical exact URI), access <=15m; proposed refresh rotation + absolute 7d and server revocation. Private persistent signing AND encryption keys and Data Protection keys (separate per env; no ephemeral keys in cloud); maintain overlapping public signing keys and test rollover, correct Render forwarded proxy configuration. Exact approved client redirects, scopes/audience; consent/first-party policy; BFF web in phase 03, never token storage in browser. Server-side session/device, status, audit, per-resource policy; no client-supplied role. Need explicit recovery and verification single-use persisted challenge, rate limits per IP/account, generic response, CSRF/nonce/state and separate mail sink/provider. No email sends until consent. YMo D-012 still unresolved; don't change YMo/main/production or publish YMo client.

Add schema only after actual module model, EF-generated additive migration, locked restore, PostgreSQL + negative tests, artifact review (runtime grants per table, direct privileged migration), explicit owner approval and planned readiness-safe deployment. Current PR is only a compatibility spike, not cloud migration or real account functionality.
