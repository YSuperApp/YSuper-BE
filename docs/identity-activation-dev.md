# DEV Identity activation package (disabled by default)

## Scope
The real backend runtime now has an opt-in user HTTP adapter. With the existing
`IdentityServer:Enabled=false`, only the original health/info/controller endpoints
remain. Discovery alone still denies all user-flow paths. The nested
`IdentityServer:UserFlows:Enabled` requires the parent flag, a canonical HTTPS
issuer, one exact registered client/HTTPS callback, two to ten explicitly allowlisted
synthetic `@example.invalid` addresses and a registered reviewed
`IAccountVerificationMailbox`. Program intentionally provides **no cloud mailbox
implementation**: flipping the nested flag without that dependency fails startup.
Never enable it merely to test discovery. No client, role, user, secret, SQL grant,
outbox schema or migration is auto-provisioned. No main/Production/YMo change.

The actual runtime adapter (not the prior IdentityWire fixture) maps same-origin
CSRF-checked account registration, verification, resend, recovery/reset and login.
Registration accepts no role field and transactionally assigns only the
pre-provisioned Customer role. Restrict registration/login/resend/recovery and
challenge consumption to the synthetic allowlist. No provider/email is configured.
The request/body limit is 16 KiB, cookies Secure/HttpOnly, fixed no-store/referrer
headers, process-local bounded login/account quotas shared across endpoints,
server-side challenge budgets; no forwarded client IP. No public signup UI yet.
Authorization GET is read-only and returns consent data and a short-lived protected
request binding; POST requires exact origin, anti-forgery token and protected proof
bound to subject/session/client/redirect/response mode/scope/state/nonce/S256.
Only configured public client and callback, exact grant/stamp/session binding,
7-day absolute sessions, 15-minute access, rolling non-sliding refresh with zero
reuse leeway. No human System grant. GET/PATCH me and bearer logout one/all use
authoritative scope/role/session checks; optimistic version and no userId override.
Response bytes buffered until transaction commit; uncertain commit requires fresh
authorization, never replay a stale refresh. No production consent UI, durable audit,
timing equivalence, multi-node rate limiter, traffic load test, or full transport
fault injection claim.

## Runtime privileges proposal (owner review required before cloud changes)

CI candidate tests against a dedicated non-owner login on migrated disposable PG:
- SELECT only: public.__EFMigrationsHistory, AspNetRoles, OpenIddictApplications,
  OpenIddictScopes; operators provision the exact Customer role and exact client.
- SELECT/INSERT only: DataProtectionKeys (previous owner approval is separate),
  AspNetUserRoles (fixed Customer assignment).
- SELECT/INSERT/UPDATE: AspNetUsers, UserProfiles, IdentitySessions,
  IdentityChallenges, OpenIddictTokens, OpenIddictAuthorizations.
- No DELETE, CREATE, TRUNCATE, DDL, replication, CREATEROLE, grant option, migration
  writes, or role/client provisioning by runtime. App-layer table privileges do not
  replace subject authorization. A restricted role with table UPDATE on AspNetUsers
  represents credential authority; isolate service and audit. Review actual provider
  query/privilege evidence before approval; trim grants further when tested.
- Seed only one first-party public authorization-code/refresh client with exact
  reviewed HTTPS redirect, S256 requirement, response type code, explicit consent,
  profile.read/profile.write scopes; no implicit/client credentials/System/other
  MiniApp scopes, wildcard or client secret. Determine exact FE/BFF callback with
  Phase 03; no guessed callback for cloud. Customer role seed via owner-only
  operator; never accept role from requests.

## Mailbox/outbox proposal, not implemented on cloud
Use no external delivery for DEV. Required durable outbox migration should include
message ID, challenge ID (unique for a challenge notice), recipient restricted to
configured synthetic test addresses, encrypted payload protected with a separate
Data Protection purpose, created/expiry UTC, state/attempt count/next retry UTC,
lease/version, delivered/consumed UTC. Enqueue transactionally with issue/replace
challenge; claim via bounded batches and row locks; retry with backoff and lease
expiry until challenge expires, idempotent per message ID. No plaintext secret in
DB/logs; expire/delete encrypted payload under reviewed retention/operator policy.
An access-controlled operator-only reader must require scoped authentication and
audit, never public mailbox listing or logging proof. Do not create any external
recipient or send real email. Migration, checksum, mailbox operator auth and exact
new privileges require review/approval; until that implementation exists the
nested flag remains false. Current account service has post-commit bounded resend,
not durable delivery. CI mailbox is synthetic in-process only, never deployed.

## Activation checklist
1. Verify Render immediate proxy addresses and header stripping contract for the
   actual service. Render documents TLS termination but not a stable immediate
   proxy address guarantee. Do not trust all or accept an arbitrary X-Forwarded-For;
   do not disable OpenIddict transport security. If not verified, keep both flags off.
2. Confirm correct Neon DEV DB/branch, exact schema migrations, minimal grants and
   certificate/key ring readiness. Review DML, client seed, durable outbox migration,
   secret/operator access and activation separately with project owner.
3. Code/CI, exact deployed SHA, smoke on public health and expected 404 on disabled
   paths. No actual cloud auth UAT until gates above, mailbox and reviewed first-party
   consent/BFF callback are implemented. Test two synthetic users on DEV after approval.
